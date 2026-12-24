// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros

//! Block payload format tests: every i64 timestamp round-trips in new
//! segments, segments of the previous format stay readable, and a block
//! whose timestamps contradict its header is an error (SONNY-8466).

const std = @import("std");
const thread_pool = @import("thread_pool");
const types = @import("types.zig");
const limits = @import("limits.zig");
const gorilla = @import("encoding/gorilla.zig");
const segment = @import("segment.zig");
const migration = @import("migration.zig");
const Engine = @import("engine.zig").Engine;

const Point = types.Point;
const Crc32C = std.hash.crc.Crc32Iscsi;
const testing = std.testing;
const min_i64 = std.math.minInt(i64);
const max_i64 = std.math.maxInt(i64);

// Whole segment files as written by v0.2.27: one block of series 1.
// Do not regenerate them with the current writer.

/// TSSEG002, `legacy_points` (milliseconds, about 1 s apart).
const legacy_segment = hex("54535345473030320100000000000000000000000000000000e19a4b9b010000b8ec9a4b9b01000004000000fdffffffffffffff0c000000000000001f0000000000000000000000000000000a000000000000000c0000000000000025000000a6ae06370000019b4b9ae100000000000000000ae3e8bffffffffffffffde0f7ffffffffffffff8dc801000000010000000000000000000000000000000800000000000000010000009c10054689000000000000000a09094745534554");
/// TSSEG003, `legacy_points`, sealed under `legacy_encryption`.
const legacy_encrypted_segment = hex("54535345473030330100000000000000000000000000000000e19a4b9b010000b8ec9a4b9b01000004000000fdffffffffffffff0c000000000000001f0000000000000000000000000000000a000000000000000c00000000000000250000000000000067667587e3e25de045358dcec457115f93550d27b2b1cf7a7d91486952fcc94f020635e9c563d9aa312922b6b79bea969445c18a7964b1bc33b6e4aeec7dbf2d6401000000010000000000000000000000000000000800000000000000010000009c100546a5000000000000000a09094745534554");
/// TSSEG002, `legacy_wide_points` (nanoseconds, 5 s apart): the first
/// delta-of-delta did not fit the old 32-bit field.
const legacy_wide_segment = hex("5453534547303032010000000000000000000000000000000040ba0364de83180024c65766de83180300000001000000000000000300000000000000060000000000000000000000000000000100000000000000030000000000000026000000816fc2041883de6403ba40000000000000000001f2a05f2008000000000000000d00000000000000008001000000010000000000000000000000000000000800000000000000010000009c1005468a000000000000000a09094745534554");

const legacy_points = [_]Point{
    .{ .ts = 1766500000000, .value = 10 },
    .{ .ts = 1766500001000, .value = -3 },
    .{ .ts = 1766500002007, .value = 12 },
    .{ .ts = 1766500003000, .value = 12 },
};
const legacy_wide_points = [_]Point{
    .{ .ts = 1766500000000000000, .value = 1 },
    .{ .ts = 1766500005000000000, .value = 2 },
    .{ .ts = 1766500010000000000, .value = 3 },
};
const legacy_encryption: segment.EncryptionContext = .{
    .key = @splat(0x42),
    .graph_uuid = @splat(0x77),
    .segment_id = 7,
};

fn hex(comptime text: []const u8) [text.len / 2]u8 {
    @setEvalBranchQuota(100_000);
    var out: [text.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, text) catch unreachable;
    return out;
}

const TestDir = struct {
    tmp: testing.TmpDir,
    path: [:0]u8,

    fn init() !TestDir {
        var tmp = testing.tmpDir(.{});
        errdefer tmp.cleanup();
        return .{ .tmp = tmp, .path = try tmp.dir.realPathFileAlloc(ioCtx(), ".", testing.allocator) };
    }

    fn deinit(self: *TestDir) void {
        testing.allocator.free(self.path);
        self.tmp.cleanup();
    }

    fn file(self: *const TestDir, name: []const u8) ![]u8 {
        return std.fmt.allocPrint(testing.allocator, "{s}/{s}", .{ self.path, name });
    }

    fn write(self: *const TestDir, name: []const u8, bytes: []const u8) !void {
        try self.tmp.dir.writeFile(ioCtx(), .{ .sub_path = name, .data = bytes });
    }

    fn read(self: *const TestDir, name: []const u8) ![]u8 {
        return self.tmp.dir.readFileAlloc(ioCtx(), name, testing.allocator, .unlimited);
    }
};

fn ioCtx() std.Io {
    return std.Io.Threaded.global_single_threaded.io();
}

fn expectPoints(expected: []const Point, actual: []const Point) !void {
    try testing.expectEqual(expected.len, actual.len);
    for (expected, actual) |e, a| {
        try testing.expectEqual(e.ts, a.ts);
        try testing.expectEqual(e.value, a.value);
    }
}

fn expectCodecRoundTrip(points: []const Point) !void {
    var enc = try gorilla.GorillaEncoder.init(testing.allocator);
    defer enc.deinit();
    for (points) |p| try enc.encodePoint(p);
    const data = try enc.getCompressedData(testing.allocator);
    defer testing.allocator.free(data);

    var dec = gorilla.GorillaDecoder.init(data, @intCast(points.len));
    const decoded = try dec.decodeAll(testing.allocator);
    defer testing.allocator.free(decoded);
    try expectPoints(points, decoded);
}

/// Decode the only block of the segment file `name`.
fn decodeSegment(dir: *const TestDir, name: []const u8, enc: ?segment.EncryptionContext) ![]Point {
    const path = try dir.file(name);
    defer testing.allocator.free(path);
    var r = try segment.SegmentReader.initWithEncryption(testing.allocator, path, enc);
    defer r.deinit();
    var it = r.iterator();
    const block = (try it.next()) orelse return error.MissingBlock;
    return block.decodePoints(testing.allocator);
}

/// A one-block plaintext segment with a correct CRC over any payload.
fn craftSegment(magic: *const [8]u8, stats: gorilla.BlockStats, payload: []const u8) ![]u8 {
    const header: segment.BlockHeader = .{ .series_id = 1, .stats = stats, .data_len = @intCast(payload.len) };
    var hdr: [segment.BlockHeader.encoded_size]u8 = undefined;
    header.serializeBody(&hdr);
    var crc = Crc32C.init();
    crc.update(hdr[0..segment.BlockHeader.body_size]);
    crc.update(payload);
    std.mem.writeInt(u32, hdr[segment.BlockHeader.body_size..][0..4], crc.final(), .little);
    return std.mem.concat(testing.allocator, u8, &.{ magic, &hdr, payload });
}

fn statsFor(min_ts: i64, max_ts: i64, count: u32) gorilla.BlockStats {
    return .{
        .min_ts = min_ts,
        .max_ts = max_ts,
        .count = count,
        .min_value = 0,
        .max_value = 0,
        .sum = 0,
        .first_value = 0,
        .last_value = 0,
    };
}

fn expectSeries(eng: *Engine, series_id: types.SeriesId, expected: []const Point) !void {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var it = try eng.queryPoints(arena.allocator(), series_id, min_i64, max_i64);
    for (expected) |e| {
        const got = it.next() orelse return error.MissingPoint;
        try testing.expectEqual(e.ts, got.ts);
        try testing.expectEqual(e.value, got.value);
    }
    try testing.expect(it.next() == null);
}

test "timestamp format: nanosecond and long-gap series round-trip" {
    try expectCodecRoundTrip(&.{
        .{ .ts = 0, .value = 1 },
        .{ .ts = 5_000_000_000, .value = 2 },
        .{ .ts = 10_000_000_000, .value = 3 },
    });
    try expectCodecRoundTrip(&.{
        .{ .ts = 1766500000000, .value = 1 },
        .{ .ts = 1769092000000, .value = 2 },
    });
}

test "timestamp format: every bucket edge round-trips" {
    const edges = [_]i64{ 0, 1, 63, 64, 65, 255, 256, 257, 2047, 2048, 2049, 1 << 31, (1 << 31) - 1, (1 << 31) + 1, 1 << 32, 1 << 62 };
    for (edges) |edge| {
        for ([_]i64{ edge, -edge }) |dod| {
            // Second point: delta-of-delta == dod; third: back to delta 0.
            try expectCodecRoundTrip(&.{
                .{ .ts = 0, .value = 0 },
                .{ .ts = dod, .value = 1 },
                .{ .ts = dod, .value = -1 },
            });
        }
    }
}

test "timestamp format: random points over the full i64 range round-trip" {
    const special = [_]i64{ min_i64, min_i64 + 1, -1, 0, 1, max_i64 - 1, max_i64 };
    for (0..200) |seed| {
        var prng = std.Random.DefaultPrng.init(0x8466_0000 + seed);
        const rng = prng.random();
        var points: [64]Point = undefined;
        var ts: i64 = rng.int(i64);
        var value: i64 = 0;
        for (&points) |*p| {
            const shift = rng.int(u6);
            // Steps of every magnitude, in both directions: not sorted.
            ts = switch (rng.uintLessThan(u8, 8)) {
                0 => special[rng.uintLessThan(usize, special.len)],
                1 => rng.int(i64),
                else => ts +% (rng.int(i64) >> shift),
            };
            value = switch (rng.uintLessThan(u8, 8)) {
                0 => special[rng.uintLessThan(usize, special.len)],
                1 => value,
                2 => value ^ (@as(i64, 1) << rng.int(u6)),
                else => value +% (rng.int(i64) >> rng.int(u6)),
            };
            p.* = .{ .ts = ts, .value = value };
        }
        expectCodecRoundTrip(&points) catch |err| {
            std.debug.print("seed {d}\n", .{seed});
            return err;
        };
    }
}

test "timestamp format: segments of the previous format stay readable" {
    var dir = try TestDir.init();
    defer dir.deinit();
    try dir.write("old.tsseg", &legacy_segment);
    try dir.write("old_enc.tsseg", &legacy_encrypted_segment);

    const plain = try decodeSegment(&dir, "old.tsseg", null);
    defer testing.allocator.free(plain);
    try expectPoints(&legacy_points, plain);

    const sealed = try decodeSegment(&dir, "old_enc.tsseg", legacy_encryption);
    defer testing.allocator.free(sealed);
    try expectPoints(&legacy_points, sealed);
}

test "timestamp format: a previous-format block that lost timestamp bits is an error" {
    var dir = try TestDir.init();
    defer dir.deinit();
    try dir.write("old_wide.tsseg", &legacy_wide_segment);
    const result = decodeSegment(&dir, "old_wide.tsseg", null);
    defer if (result) |p| testing.allocator.free(p) else |_| {};
    try testing.expectError(error.LegacyTimestampMismatch, result);
}

test "timestamp format: an encrypted block that fails the timestamp check is freed once" {
    var dir = try TestDir.init();
    defer dir.deinit();
    // The GCM tag does not cover the header, so its max_ts can be edited
    // to get past decryption and fail in the comparison.
    var file = legacy_encrypted_segment;
    file[8 + 24] ^= 1;
    try dir.write("old_enc.tsseg", &file);
    const result = decodeSegment(&dir, "old_enc.tsseg", legacy_encryption);
    defer if (result) |p| testing.allocator.free(p) else |_| {};
    try testing.expectError(error.LegacyTimestampMismatch, result);
}

test "timestamp format: v1 migration keeps the previous payload format" {
    var dir = try TestDir.init();
    defer dir.deinit();
    const body_end = 8 + segment.BlockHeader.body_size;
    inline for (.{ legacy_segment, legacy_wide_segment }, .{ "a", "b" }) |old, name| {
        const data_len = std.mem.readInt(u32, old[8 + 84 ..][0..4], .little);
        const v1 = try std.mem.concat(testing.allocator, u8, &.{
            &migration.SEGMENT_MAGIC_V1, old[8..body_end], old[body_end + 4 ..][0..data_len],
        });
        defer testing.allocator.free(v1);
        try dir.write(name ++ "1.tsseg", v1);
        const src = try dir.file(name ++ "1.tsseg");
        defer testing.allocator.free(src);
        const dst = try dir.file(name ++ "2.tsseg");
        defer testing.allocator.free(dst);
        try testing.expectEqual(@as(u32, 1), try migration.migrateSegment(testing.allocator, src, dst));
    }

    const good = try decodeSegment(&dir, "a2.tsseg", null);
    defer testing.allocator.free(good);
    try expectPoints(&legacy_points, good);
    const bad = decodeSegment(&dir, "b2.tsseg", null);
    defer if (bad) |p| testing.allocator.free(p) else |_| {};
    try testing.expectError(error.LegacyTimestampMismatch, bad);
}

test "timestamp format: new segments carry a magic that earlier versions refuse" {
    var dir = try TestDir.init();
    defer dir.deinit();
    inline for (.{ null, legacy_encryption }, .{ "TSSEG004", "TSSEG005" }) |enc, magic| {
        const path = try dir.file("new.tsseg");
        defer testing.allocator.free(path);
        {
            var w = try segment.SegmentWriter.initWithEncryption(testing.allocator, path, enc);
            defer w.deinit();
            try w.writeBlock(1, &legacy_wide_points);
            try w.sync();
        }
        const bytes = try dir.read("new.tsseg");
        defer testing.allocator.free(bytes);
        try testing.expectEqualStrings(magic, bytes[0..8]);
        const decoded = try decodeSegment(&dir, "new.tsseg", enc);
        defer testing.allocator.free(decoded);
        try expectPoints(&legacy_wide_points, decoded);
    }
}

test "timestamp format: an encrypted segment relabelled as the previous format is refused" {
    var dir = try TestDir.init();
    defer dir.deinit();
    const path = try dir.file("new.tsseg");
    defer testing.allocator.free(path);
    {
        var w = try segment.SegmentWriter.initWithEncryption(testing.allocator, path, legacy_encryption);
        defer w.deinit();
        try w.writeBlock(1, &legacy_points);
        try w.sync();
    }
    const bytes = try dir.read("new.tsseg");
    defer testing.allocator.free(bytes);
    @memcpy(bytes[0..8], "TSSEG003");
    try dir.write("new.tsseg", bytes);
    const result = decodeSegment(&dir, "new.tsseg", legacy_encryption);
    defer if (result) |p| testing.allocator.free(p) else |_| {};
    try testing.expectError(error.DecryptionFailed, result);
}

test "timestamp format: nanosecond data survives flush, reopen and compaction" {
    var dir = try TestDir.init();
    defer dir.deinit();
    var pool = try thread_pool.ThreadPool.init(testing.allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    const later = [_]Point{ .{ .ts = 1766500015000000000, .value = 4 }, .{ .ts = 1769092000000000000, .value = 5 } };
    {
        var eng = try Engine.init(testing.allocator, .{ .data_dir = dir.path }, &pool);
        defer eng.deinit();
        try eng.appendPoints(1, &legacy_wide_points);
        try eng.flush();
        try eng.appendPoints(1, &later);
        try eng.flush();
        if (eng.lastBackgroundError()) |err| return err;
    }
    var eng = try Engine.init(testing.allocator, .{ .data_dir = dir.path }, &pool);
    defer eng.deinit();
    try expectSeries(&eng, 1, &(legacy_wide_points ++ later));
    try eng.compactAll();
    try testing.expectEqual(@as(usize, 1), eng.man.segments.items.len);
    try expectSeries(&eng, 1, &(legacy_wide_points ++ later));
}

/// Leaves a data directory whose only segment holds `points` (series 1)
/// and is the given file of the previous format.
fn seedLegacySegment(dir: *TestDir, pool: *thread_pool.ThreadPool, points: []const Point, file: []const u8) !u64 {
    var eng = try Engine.init(testing.allocator, .{ .data_dir = dir.path }, pool);
    defer eng.deinit();
    try eng.appendPoints(1, points);
    try eng.flush();
    const id = eng.man.segments.items[0].id;
    var name: [32]u8 = undefined;
    try dir.write(try std.fmt.bufPrint(&name, "{d}.tsseg", .{id}), file);
    return id;
}

test "timestamp format: appending after a previous-format segment and compacting both" {
    var dir = try TestDir.init();
    defer dir.deinit();
    var pool = try thread_pool.ThreadPool.init(testing.allocator, .{ .max_threads = 1 });
    defer pool.deinit();
    _ = try seedLegacySegment(&dir, &pool, &legacy_points, &legacy_segment);

    const later = [_]Point{ .{ .ts = 1769092000000, .value = 7 }, .{ .ts = 1769092000064, .value = 8 } };
    {
        var eng = try Engine.init(testing.allocator, .{ .data_dir = dir.path }, &pool);
        defer eng.deinit();
        try eng.appendPoints(1, &later);
        try eng.flush();
        try expectSeries(&eng, 1, &(legacy_points ++ later));
        try eng.compactAll();
        try testing.expectEqual(@as(usize, 1), eng.man.segments.items.len);
    }
    var eng = try Engine.init(testing.allocator, .{ .data_dir = dir.path }, &pool);
    defer eng.deinit();
    try expectSeries(&eng, 1, &(legacy_points ++ later));
}

test "timestamp format: compaction keeps its inputs when a block cannot be decoded" {
    var dir = try TestDir.init();
    defer dir.deinit();
    var pool = try thread_pool.ThreadPool.init(testing.allocator, .{ .max_threads = 1 });
    defer pool.deinit();
    const id = try seedLegacySegment(&dir, &pool, &legacy_wide_points, &legacy_wide_segment);

    var eng = try Engine.init(testing.allocator, .{ .data_dir = dir.path }, &pool);
    defer eng.deinit();
    try eng.appendPoints(2, &legacy_points);
    // Overlaps the first segment in time, so both are compacted together.
    try eng.appendPoints(2, legacy_wide_points[0..1]);
    try eng.flush();

    try testing.expectError(error.LegacyTimestampMismatch, eng.compactAll());
    try testing.expectEqual(@as(usize, 2), eng.man.segments.items.len);
    try testing.expectEqual(id, eng.man.segments.items[0].id);

    // The other series is unaffected, and no partial output is left behind.
    try expectSeries(&eng, 2, &(legacy_points ++ legacy_wide_points[0..1].*));
    try testing.expectError(error.LegacyTimestampMismatch, expectSeries(&eng, 1, &legacy_wide_points));
    var files: usize = 0;
    var d = try dir.tmp.dir.openDir(ioCtx(), ".", .{ .iterate = true });
    defer d.close(ioCtx());
    var it = d.iterate();
    while (try it.next(ioCtx())) |entry| {
        if (std.mem.endsWith(u8, entry.name, ".tsseg")) files += 1;
    }
    try testing.expectEqual(@as(usize, 2), files);
}

// The tests below ended the process before SONNY-8466.

test "timestamp format: far apart timestamps replay from the WAL and flush" {
    var dir = try TestDir.init();
    defer dir.deinit();
    var pool = try thread_pool.ThreadPool.init(testing.allocator, .{ .max_threads = 1 });
    defer pool.deinit();
    const points = [_]Point{ .{ .ts = min_i64, .value = 1 }, .{ .ts = 0, .value = 2 }, .{ .ts = max_i64, .value = 3 } };
    {
        var eng = try Engine.init(testing.allocator, .{ .data_dir = dir.path }, &pool);
        defer eng.deinit();
        try eng.appendPoints(1, &points);
    }
    {
        var eng = try Engine.init(testing.allocator, .{ .data_dir = dir.path }, &pool);
        defer eng.deinit();
        try expectSeries(&eng, 1, &points);
        try eng.flush();
        if (eng.lastBackgroundError()) |err| return err;
    }
    var eng = try Engine.init(testing.allocator, .{ .data_dir = dir.path }, &pool);
    defer eng.deinit();
    try expectSeries(&eng, 1, &points);
}

test "timestamp format: damaged payload with a valid CRC is an error" {
    var dir = try TestDir.init();
    defer dir.deinit();

    // All ones after the first point: a value envelope wider than 64 bits.
    const wide_envelope = [_]u8{0} ** 16 ++ [_]u8{0xFF} ** 24;
    // First timestamp maxInt(i64), then delta-of-delta +1 (code 10, 7 bits), same value.
    const past_max = [_]u8{0x7F} ++ [_]u8{0xFF} ** 7 ++ [_]u8{0} ** 8 ++ [_]u8{ 0x80, 0x80 };

    for ([_]*const [8]u8{ "TSSEG002", "TSSEG004" }) |magic| {
        for ([_][]const u8{ &wide_envelope, &past_max }, [_]i64{ 0, max_i64 }) |payload, first| {
            const file = try craftSegment(magic, statsFor(first, first, 2), payload);
            defer testing.allocator.free(file);
            try dir.write("damaged.tsseg", file);
            const result = decodeSegment(&dir, "damaged.tsseg", null);
            defer if (result) |p| testing.allocator.free(p) else |_| {};
            if (result) |_| return error.TestUnexpectedResult else |err| switch (@as(anyerror, err)) {
                error.BlockCorrupted, error.LegacyTimestampMismatch => {},
                else => return err,
            }
        }
    }
}

test "timestamp format: a full block without any compression stays under the size limit" {
    var dir = try TestDir.init();
    defer dir.deinit();
    const points = try testing.allocator.alloc(Point, limits.MAX_POINTS_PER_BLOCK_ABSOLUTE);
    defer testing.allocator.free(points);
    // Every delta-of-delta needs 64 bits, and every XOR (63 significant
    // bits, alternately without the lowest and the highest) an envelope.
    var value: i64 = 0;
    for (points, 0..) |*p, i| {
        p.* = .{ .ts = if (i % 2 == 0) min_i64 / 4 else max_i64 / 4, .value = value };
        value ^= @bitCast(if (i % 2 == 0) ~@as(u64, 1) else ~@as(u64, 0) >> 1);
    }

    for ([_]?segment.EncryptionContext{ null, legacy_encryption }) |enc| {
        const path = try dir.file("full.tsseg");
        defer testing.allocator.free(path);
        {
            var w = try segment.SegmentWriter.initWithEncryption(testing.allocator, path, enc);
            defer w.deinit();
            try w.writeBlock(1, points);
            try w.sync();
        }
        var r = try segment.SegmentReader.initWithEncryption(testing.allocator, path, enc);
        defer r.deinit();
        var it = r.iterator();
        const block = (try it.next()) orelse return error.MissingBlock;
        // 69 bits of timestamp and 77 of value per point after the first.
        try testing.expectEqual((128 + (points.len - 1) * 146 + 7) / 8, block.header.data_len);
        const decoded = try block.decodePoints(testing.allocator);
        defer testing.allocator.free(decoded);
        try expectPoints(points, decoded);
    }
}
