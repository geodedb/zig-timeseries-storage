// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros

//! Opening a data directory whose manifest slots are missing or damaged
//! (SONNY-8466).

const std = @import("std");
const testing = std.testing;
const thread_pool = @import("thread_pool");
const engine = @import("engine.zig");
const Engine = engine.Engine;
const manifest = @import("manifest.zig");
const segment = @import("segment.zig");

const io = std.Io.Threaded.global_single_threaded.io();

/// A store in a temporary directory: series 1 with a point at each of
/// 1..`flushes`, every point in a segment of its own.
const Store = struct {
    tmp: testing.TmpDir,
    path: [:0]u8,
    pool: thread_pool.ThreadPool,

    fn init(self: *Store, flushes: i64) !void {
        self.tmp = testing.tmpDir(.{});
        errdefer self.tmp.cleanup();
        self.path = try self.tmp.dir.realPathFileAlloc(io, ".", testing.allocator);
        errdefer testing.allocator.free(self.path);
        self.pool = try thread_pool.ThreadPool.init(testing.allocator, .{ .max_threads = 1 });
        errdefer self.pool.deinit();
        var eng = try self.open();
        defer eng.deinit();
        var ts: i64 = 1;
        while (ts <= flushes) : (ts += 1) {
            try eng.appendPoints(1, &.{.{ .ts = ts, .value = ts }});
            try eng.flush();
        }
    }

    fn deinit(self: *Store) void {
        self.pool.deinit();
        testing.allocator.free(self.path);
        self.tmp.cleanup();
    }

    fn open(self: *Store) !Engine {
        return Engine.init(testing.allocator, .{ .data_dir = self.path }, &self.pool);
    }

    fn expectRefused(self: *Store, expected: anyerror) !void {
        var eng = self.open() catch |err| return testing.expectEqual(expected, @as(anyerror, err));
        eng.deinit();
        return error.TestExpectedError;
    }

    fn flipByte(self: *Store, name: []const u8) !void {
        const f = try self.tmp.dir.openFile(io, name, .{ .mode = .read_write });
        defer f.close(io);
        var b: [1]u8 = undefined;
        _ = try f.readPositionalAll(io, &b, 40);
        b[0] ^= 0xff;
        try f.writePositionalAll(io, &b, 40);
    }

    fn read(self: *Store, name: []const u8) ![]u8 {
        return self.tmp.dir.readFileAlloc(io, name, testing.allocator, .unlimited);
    }
};

fn expectTimestamps(eng: *Engine, expected: []const i64) !void {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const it = try eng.queryPoints(arena.allocator(), 1, std.math.minInt(i64), std.math.maxInt(i64));
    for (expected) |ts| try testing.expectEqual(ts, (it.next() orelse return error.MissingPoint).ts);
    try testing.expectEqual(null, it.next());
}

test "open: segments without a manifest are not a new store" {
    var s: Store = undefined;
    try s.init(2);
    defer s.deinit();
    try s.tmp.dir.deleteFile(io, "manifest.a");
    try s.tmp.dir.deleteFile(io, "manifest.b");
    try s.expectRefused(error.ManifestMissing);
    // Without the WAL as well, and nothing is created on the way.
    try s.tmp.dir.deleteFile(io, "ts.wal");
    try s.tmp.dir.deleteFile(io, "ts.uuid");
    try s.expectRefused(error.ManifestMissing);
    try testing.expectError(error.FileNotFound, s.tmp.dir.access(io, "ts.uuid", .{}));
}

test "open: a manifest slot that cannot be read fails the open" {
    var s: Store = undefined;
    try s.init(1);
    defer s.deinit();
    // manifest.b is the only slot. A directory in place of the other one
    // is neither missing nor damaged.
    try s.tmp.dir.createDir(io, "manifest.a", .default_dir);
    try s.expectRefused(error.IsDir);
    try s.tmp.dir.deleteFile(io, "manifest.b");
    try s.expectRefused(error.IsDir);
}

test "open: an empty manifest slot next to no other fails the open" {
    var s: Store = undefined;
    try s.init(0);
    defer s.deinit();
    try s.tmp.dir.writeFile(io, .{ .sub_path = "manifest.b", .data = "" });
    try s.expectRefused(error.FileTooSmall);
}

test "open: the older manifest slot is reported and no segment id is used twice" {
    var s: Store = undefined;
    try s.init(2);
    defer s.deinit();
    const before = try s.read("2.tsseg");
    defer testing.allocator.free(before);
    try s.flipByte("manifest.a"); // the newer slot

    var eng = try s.open();
    defer eng.deinit();
    try testing.expectEqual(@as(u64, 1), eng.stats().manifest_fallbacks);
    try testing.expectEqual(@as(?anyerror, error.ChecksumMismatch), eng.lastBackgroundError());

    try eng.appendPoints(1, &.{.{ .ts = 3, .value = 3 }});
    try eng.flush();
    try expectTimestamps(&eng, &.{ 1, 3 });
    const after = try s.read("2.tsseg");
    defer testing.allocator.free(after);
    try testing.expectEqualSlices(u8, before, after);
    try testing.expectEqual(@as(u64, 3), eng.man.segments.items[1].id);
}

test "open: an intact store reports no fallback" {
    var s: Store = undefined;
    try s.init(2);
    defer s.deinit();
    var eng = try s.open();
    defer eng.deinit();
    try testing.expectEqual(@as(u64, 0), eng.stats().manifest_fallbacks);
    try testing.expectEqual(null, eng.lastBackgroundError());
    try expectTimestamps(&eng, &.{ 1, 2 });
}

test "open: a store that stopped during its first flush keeps its points" {
    var s: Store = undefined;
    try s.init(0);
    defer s.deinit();
    {
        var eng = try s.open();
        defer eng.deinit();
        try eng.appendPoints(1, &.{ .{ .ts = 1, .value = 1 }, .{ .ts = 2, .value = 2 } });
    }
    // The segment was written, the first manifest was not.
    const partial = segment.SEGMENT_MAGIC_V4 ++ [_]u8{0} ** 20;
    try s.tmp.dir.writeFile(io, .{ .sub_path = "1.tsseg", .data = &partial });
    var eng = try s.open();
    defer eng.deinit();
    try expectTimestamps(&eng, &.{ 1, 2 });
    try eng.flush();
    try testing.expectEqual(@as(u64, 2), eng.man.segments.items[0].id);
    try expectTimestamps(&eng, &.{ 1, 2 });
}

test "open: two slots with the same counter" {
    var s: Store = undefined;
    try s.init(1);
    defer s.deinit();
    const slot = try s.read("manifest.b");
    defer testing.allocator.free(slot);
    try s.tmp.dir.writeFile(io, .{ .sub_path = "manifest.a", .data = slot });
    var m = try manifest.Manifest.init(testing.allocator, s.path);
    defer m.deinit();
    try testing.expectEqual(@as(usize, 1), m.segments.items.len);
}

test "compaction: a damaged segment stays, whatever the damage" {
    const Damage = enum { footer, block_length, cut, magic };
    for (std.enums.values(Damage)) |damage| {
        var s: Store = undefined;
        try s.init(3);
        defer s.deinit();
        const good = try s.read("1.tsseg");
        defer testing.allocator.free(good);
        var eng = try s.open();
        defer eng.deinit();
        switch (damage) {
            .footer => {
                good[good.len - 1] ^= 0xff;
                good[good.len - 25] ^= 0xff;
            },
            .block_length => good[segment.SEGMENT_MAGIC.len + 86] ^= 0xff,
            .cut => {},
            .magic => good[0] ^= 0xff,
        }
        const len = if (damage == .cut) segment.SEGMENT_MAGIC.len + 95 else good.len;
        try s.tmp.dir.writeFile(io, .{ .sub_path = "1.tsseg", .data = good[0..len] });

        try eng.compactAll();
        try testing.expect(eng.lastBackgroundError() != null);
        try testing.expectEqual(2, eng.man.segments.items.len);
        const after = try s.read("1.tsseg");
        defer testing.allocator.free(after);
        try testing.expectEqualSlices(u8, good[0..len], after);
    }
}

test "identity: a new store gets one of its own" {
    var stores: [2]Store = undefined;
    var ids: [2][16]u8 = undefined;
    for (&stores, &ids, 0..) |*s, *id, i| {
        try s.init(if (i == 0) 1 else 0);
        errdefer s.deinit();
        const file = try s.read("ts.uuid");
        defer testing.allocator.free(file);
        @memcpy(id, file);
        try testing.expect(!std.mem.allEqual(u8, id, 0));
        // The same one after reopening, with and without a manifest.
        var eng = try s.open();
        defer eng.deinit();
        try testing.expectEqual(id.*, eng.man.ts_uuid);
    }
    defer for (&stores) |*s| s.deinit();
    try testing.expect(!std.mem.eql(u8, &ids[0], &ids[1]));
    // The manifest of one store is refused with the identity of the other.
    try stores[0].tmp.dir.writeFile(io, .{ .sub_path = "ts.uuid", .data = &ids[1] });
    try stores[0].expectRefused(error.UuidMismatch);
}

test "identity: a store of an earlier version keeps zero" {
    var s: Store = undefined;
    try s.init(0);
    defer s.deinit();
    const zero: [16]u8 = @splat(0);
    try s.tmp.dir.writeFile(io, .{ .sub_path = "ts.uuid", .data = &zero });
    for (0..2) |i| {
        var eng = try s.open();
        defer eng.deinit();
        try testing.expectEqual(zero, eng.man.ts_uuid);
        try eng.appendPoints(1, &.{.{ .ts = @intCast(i), .value = 1 }});
        try eng.flush();
    }
}

test "salvage: only a damaged or missing segment is dropped" {
    var s: Store = undefined;
    try s.init(2);
    defer s.deinit();
    const config: engine.EngineConfig = .{ .data_dir = s.path, .wal_recovery = .salvage };
    // Cannot be opened, which says nothing about its content.
    const good = try s.read("1.tsseg");
    defer testing.allocator.free(good);
    try s.tmp.dir.deleteFile(io, "1.tsseg");
    try s.tmp.dir.symLink(io, "1.tsseg", "1.tsseg", .{});
    try testing.expectError(error.SymLinkLoop, Engine.init(testing.allocator, config, &s.pool));
    try s.tmp.dir.deleteFile(io, "1.tsseg");

    try s.tmp.dir.writeFile(io, .{ .sub_path = "1.tsseg", .data = good[0..20] });
    var eng = try Engine.init(testing.allocator, config, &s.pool);
    defer eng.deinit();
    try expectTimestamps(&eng, &.{2});
}

test "replay: a record with a malformed payload" {
    var s: Store = undefined;
    try s.init(0);
    defer s.deinit();
    {
        var eng = try s.open();
        defer eng.deinit();
        try eng.appendPoints(1, &.{.{ .ts = 1, .value = 1 }});
        const payload: [21]u8 = @splat(0);
        var rec = @import("wal_record.zig").WalRecord{ .lsn = 0, .record_type = .append_points, .payload = &payload, .checksum = 0 };
        _ = try eng.wal.appendRecord(&rec);
        try eng.appendPoints(1, &.{.{ .ts = 2, .value = 2 }});
    }
    try s.expectRefused(error.InvalidFormat);
    var eng = try Engine.init(testing.allocator, .{ .data_dir = s.path, .wal_recovery = .salvage }, &s.pool);
    defer eng.deinit();
    try expectTimestamps(&eng, &.{ 1, 2 });
    try testing.expectEqual(1, eng.stats().wal_records_dropped);
}

/// Flips every bit of the header of a block: a query then fails or returns
/// every point, whatever its time range.
fn testDamagedHeader(encryption_key: ?[32]u8, indexed: bool) !void {
    var s: Store = undefined;
    try s.init(0);
    defer s.deinit();
    const config: engine.EngineConfig = .{ .data_dir = s.path, .encryption_key = encryption_key };
    {
        var eng = try Engine.init(testing.allocator, config, &s.pool);
        defer eng.deinit();
        // Compaction output blocks hold 256 points.
        for ([_]u128{ 1, 2 }) |series| {
            for (0..600) |ts| try eng.appendPoints(series, &.{.{ .ts = @intCast(ts), .value = 1 }});
        }
        try eng.flush();
        try eng.compactAll();
    }
    const good = try s.read("2.tsseg");
    defer testing.allocator.free(good);
    const path = try segment.segmentPath(testing.allocator, s.path, 2);
    defer testing.allocator.free(path);
    var offsets: [6]u64 = undefined;
    var data_end: u64 = 0;
    {
        var r = try segment.SegmentReader.initWithEncryption(testing.allocator, path, if (encryption_key) |k| .{ .key = k, .graph_uuid = @splat(0), .segment_id = 2 } else null);
        defer r.deinit();
        data_end = r.data_end_offset;
        var it = r.iterator();
        for (&offsets) |*o| o.* = (try it.next()).?.header_offset;
        try testing.expectEqual(null, try it.next());
    }
    const bad = try testing.allocator.dupe(u8, if (indexed) good else good[0..@intCast(data_end)]);
    defer testing.allocator.free(bad);
    for (offsets) |offset| {
        for (0..segment.BlockHeader.encoded_size * 8) |bit| {
            const byte = &bad[@intCast(offset + bit / 8)];
            const mask = @as(u8, 1) << @intCast(bit % 8);
            byte.* ^= mask;
            defer byte.* ^= mask;
            try s.tmp.dir.writeFile(io, .{ .sub_path = "2.tsseg", .data = bad });
            var eng = try Engine.init(testing.allocator, config, &s.pool);
            defer eng.deinit();
            var arena = std.heap.ArenaAllocator.init(testing.allocator);
            defer arena.deinit();
            for ([_][2]i64{ .{ 0, 599 }, .{ 300, 310 } }) |range| {
                const it = eng.queryPoints(arena.allocator(), 1, range[0], range[1]) catch continue;
                var ts = range[0];
                while (it.next()) |pt| : (ts += 1) try testing.expectEqual(ts, pt.ts);
                errdefer std.debug.print("block at {d}, bit {d}\n", .{ offset, bit });
                try testing.expectEqual(range[1] + 1, ts);
            }
        }
    }
}

test "query: a damaged block header hides no points" {
    try testDamagedHeader(null, true);
}

test "query: a damaged block header hides no points without an index" {
    try testDamagedHeader(null, false);
}

test "query: a damaged block header hides no points in an encrypted segment" {
    try testDamagedHeader(@splat(3), true);
}

test "manifest: a list of segments that could not be read back is not written" {
    var s: Store = undefined;
    try s.init(0);
    defer s.deinit();
    const path = try std.fmt.allocPrint(testing.allocator, "{s}/manifest.a", .{s.path});
    defer testing.allocator.free(path);
    var man = try manifest.Manifest.init(testing.allocator, s.path);
    defer man.deinit();
    const meta: manifest.SegmentMeta = .{ .id = 1, .min_ts = 0, .max_ts = 0, .level = 0, .point_count = 1 };
    const count = @import("limits.zig").MAX_MANIFEST_SIZE / 33;
    try man.segments.appendNTimes(testing.allocator, meta, count - 10);
    try man.writeToFile(testing.allocator, path);
    var back = (try manifest.Manifest.readFromFile(testing.allocator, path)).?;
    back.segments.deinit(testing.allocator);
    try man.segments.appendNTimes(testing.allocator, meta, 11);
    try testing.expectError(error.ManifestTooLarge, man.writeToFile(testing.allocator, path));
    back = (try manifest.Manifest.readFromFile(testing.allocator, path)).?;
    back.segments.deinit(testing.allocator);
}

test "retention: pruning and compaction take turns" {
    var s: Store = undefined;
    try s.init(1);
    defer s.deinit();
    var eng = try Engine.init(testing.allocator, .{
        .data_dir = s.path,
        .retention_max_age_ms = 100,
        .retention_now_override = 1000,
    }, &s.pool);
    defer eng.deinit();
    try eng.appendPoints(1, &.{.{ .ts = 1000, .value = 1 }});
    try eng.flush();
    const Task = struct {
        fn compact(e: *Engine, result: *anyerror!void) void {
            result.* = e.compactAll();
        }
        fn prune(e: *Engine, result: *anyerror!u32) void {
            result.* = e.pruneExpired();
        }
    };
    // The compaction has read both segments and waits to publish.
    eng.holdFiles();
    var compacted: anyerror!void = {};
    const compaction = try std.Thread.spawn(.{}, Task.compact, .{ &eng, &compacted });
    while (true) {
        s.tmp.dir.access(io, "3.tsseg", .{}) catch {
            try std.Thread.yield();
            continue;
        };
        break;
    }
    var pruned: anyerror!u32 = 0;
    const pruning = try std.Thread.spawn(.{}, Task.prune, .{ &eng, &pruned });
    try io.sleep(.fromMilliseconds(100), .awake);
    eng.releaseFiles();
    compaction.join();
    pruning.join();
    try compacted;
    // The new segment is not expired as a whole.
    try testing.expectEqual(0, try pruned);
    try testing.expectEqual(null, eng.lastBackgroundError());
    try testing.expectEqual(1, eng.man.segments.items.len);
}

test "strict order: concurrent appends to a series" {
    var s: Store = undefined;
    try s.init(0);
    defer s.deinit();
    var eng = try Engine.init(testing.allocator, .{ .data_dir = s.path, .allow_cross_segment_ooo = false }, &s.pool);
    defer eng.deinit();
    const memtable = @import("memtable.zig");
    const Append = struct {
        fn run(e: *Engine, ts: i64) void {
            e.appendPoints(1, &.{.{ .ts = ts, .value = ts }}) catch {};
        }
    };
    var ts: i64 = 0;
    while (ts < 100) : (ts += 10) {
        // All of them have seen the same newest timestamp.
        const order = &eng.append_order[memtable.shardIndex(1)];
        order.lockUncancelable(eng.io);
        var threads: [4]std.Thread = undefined;
        for (&threads, 1..) |*t, i| t.* = try std.Thread.spawn(.{}, Append.run, .{ &eng, ts + 5 - @as(i64, @intCast(i)) });
        try io.sleep(.fromMilliseconds(20), .awake);
        order.unlock(eng.io);
        for (threads) |t| t.join();
    }
    const entry = eng.active_mem.load(.acquire).shards[memtable.shardIndex(1)].series.getPtr(1).?;
    try testing.expect(entry.points.items.len >= 10);
    const items = entry.points.items;
    for (items[0 .. items.len - 1], items[1..]) |a, b| try testing.expect(a.ts <= b.ts);
}
