// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros

//! A series has one value per timestamp: the one written last, whatever
//! its size and wherever the older ones are (SONNY-8466).

const std = @import("std");
const testing = std.testing;
const thread_pool = @import("thread_pool");
const engine = @import("engine.zig");
const types = @import("types.zig");
const Engine = engine.Engine;
const Point = types.Point;

const io = std.Io.Threaded.global_single_threaded.io();

const Store = struct {
    tmp: testing.TmpDir,
    path: [:0]u8,
    pool: thread_pool.ThreadPool,
    eng: Engine,

    fn init(self: *Store) !void {
        self.tmp = testing.tmpDir(.{ .iterate = true });
        errdefer self.tmp.cleanup();
        self.path = try self.tmp.dir.realPathFileAlloc(io, ".", testing.allocator);
        errdefer testing.allocator.free(self.path);
        self.pool = try thread_pool.ThreadPool.init(testing.allocator, .{ .max_threads = 2 });
        errdefer self.pool.deinit();
        self.eng = try Engine.init(testing.allocator, .{ .data_dir = self.path }, &self.pool);
    }

    fn deinit(self: *Store) void {
        self.eng.deinit();
        self.pool.deinit();
        testing.allocator.free(self.path);
        self.tmp.cleanup();
    }

    fn put(self: *Store, ts: i64, value: i64) !void {
        try self.eng.appendPoints(1, &.{.{ .ts = ts, .value = value }});
    }

    fn waitIdle(self: *Store) void {
        self.eng.mu.lockUncancelable(self.eng.io);
        defer self.eng.mu.unlock(self.eng.io);
        while (self.eng.flushing_mem != null or self.eng.compaction_running or self.eng.flush_workers_active > 0) {
            self.eng.done_cv.waitUncancelable(self.eng.io, &self.eng.mu);
        }
    }

    fn expect(self: *Store, expected: []const Point) !void {
        try expectPoints(&self.eng, expected);
    }

    /// What an engine finds that opens the files as they are now.
    fn expectAfterCrash(self: *Store, expected: []const Point) !void {
        var copy = testing.tmpDir(.{});
        defer copy.cleanup();
        var it = self.tmp.dir.iterate();
        while (try it.next(io)) |entry| {
            if (entry.kind == .file) try self.tmp.dir.copyFile(entry.name, copy.dir, entry.name, io, .{});
        }
        const path = try copy.dir.realPathFileAlloc(io, ".", testing.allocator);
        defer testing.allocator.free(path);
        var eng = try Engine.init(testing.allocator, .{ .data_dir = path }, &self.pool);
        defer eng.deinit();
        try expectPoints(&eng, expected);
    }
};

fn expectPoints(eng: *Engine, expected: []const Point) !void {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const it = try eng.queryPoints(arena.allocator(), 1, std.math.minInt(i64), std.math.maxInt(i64));
    var got: std.ArrayList(Point) = .empty;
    while (it.next()) |p| try got.append(arena.allocator(), p);
    try testing.expectEqualSlices(Point, expected, got.items);
}

test "newest wins: within a batch, the memtable and the WAL" {
    var s: Store = undefined;
    try s.init();
    defer s.deinit();
    try s.eng.appendPoints(1, &.{ .{ .ts = 5, .value = 9 }, .{ .ts = 5, .value = 3 } });
    try s.put(7, 1);
    try s.expect(&.{ .{ .ts = 5, .value = 3 }, .{ .ts = 7, .value = 1 } });
    try s.put(5, 2);
    try s.expect(&.{ .{ .ts = 5, .value = 2 }, .{ .ts = 7, .value = 1 } });
    try s.expectAfterCrash(&.{ .{ .ts = 5, .value = 2 }, .{ .ts = 7, .value = 1 } });
    try s.eng.flush();
    try s.expect(&.{ .{ .ts = 5, .value = 2 }, .{ .ts = 7, .value = 1 } });
}

test "newest wins: across segments, the memtable and compaction" {
    var s: Store = undefined;
    try s.init();
    defer s.deinit();
    try s.put(1, 9);
    try s.eng.flush();
    try s.put(1, 5);
    try s.expect(&.{.{ .ts = 1, .value = 5 }});
    try s.eng.flush();
    try s.expect(&.{.{ .ts = 1, .value = 5 }});
    try s.eng.compactAll();
    try s.expect(&.{.{ .ts = 1, .value = 5 }});
    try s.put(1, 1);
    try s.expect(&.{.{ .ts = 1, .value = 1 }});
    try s.eng.flush();
    try s.eng.compactAll();
    try s.expect(&.{.{ .ts = 1, .value = 1 }});
}

test "newest wins: compaction over several output blocks" {
    var s: Store = undefined;
    try s.init();
    defer s.deinit();
    var expected: [1000]Point = undefined;
    for (0..3) |round| {
        for (&expected, 0..) |*p, i| p.* = .{ .ts = @intCast(i), .value = @as(i64, 100) - @as(i64, @intCast(round)) };
        try s.eng.appendPoints(1, &expected);
        try s.eng.flush();
    }
    try s.eng.compactAll();
    try s.expect(&expected);
    try testing.expectEqual(@as(u64, 1000), s.eng.man.segments.items[0].point_count);
}

test "newest wins: a level-0 segment over a compacted one with a higher id" {
    var s: Store = undefined;
    try s.init();
    defer s.deinit();
    for (1..9) |ts| {
        try s.put(@intCast(ts), 9);
        try s.eng.flush();
        s.waitIdle(); // the flush worker's own check for a compaction
        try s.eng.compactAll();
    }
    // Eight level-1 segments: this flush starts their compaction.
    try s.put(1, 3);
    try s.eng.flush();
    s.waitIdle();
    const segs = s.eng.man.segments.items;
    try testing.expectEqual(@as(usize, 2), segs.len);
    try testing.expect(segs[0].level == 0 and segs[1].level == 2 and segs[0].id < segs[1].id);

    var expected: [8]Point = undefined;
    for (&expected, 1..) |*p, ts| p.* = .{ .ts = @intCast(ts), .value = if (ts == 1) 3 else 9 };
    try s.expect(&expected);
    try s.eng.compactAll();
    try s.expect(&expected);
}

test "newest wins: next to a segment that compaction leaves out" {
    var s: Store = undefined;
    try s.init();
    defer s.deinit();
    try s.put(1, 9);
    try s.eng.flush();
    try s.eng.unreadable_segments.put(testing.allocator, s.eng.man.segments.items[0].id, {});
    try s.put(1, 3);
    try s.put(2, 3);
    try s.eng.flush();
    try s.put(2, 1);
    try s.eng.flush();
    try s.put(50, 5);
    try s.eng.flush();
    try s.eng.compactAll();
    try s.expect(&.{ .{ .ts = 1, .value = 3 }, .{ .ts = 2, .value = 1 }, .{ .ts = 50, .value = 5 } });
}

test "newest wins: concurrent writers leave the order of the WAL" {
    var s: Store = undefined;
    try s.init();
    defer s.deinit();
    const Writer = struct {
        fn run(eng: *Engine, base: i64) void {
            for (0..4000) |i| {
                eng.appendPoints(1, &.{.{ .ts = @intCast(i / 8), .value = base + @as(i64, @intCast(i)) }}) catch return;
            }
        }
    };
    var threads: [4]std.Thread = undefined;
    for (&threads, 0..) |*t, n| t.* = try std.Thread.spawn(.{}, Writer.run, .{ &s.eng, @as(i64, @intCast(n)) * 1_000_000 });
    for (threads) |t| t.join();

    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const it = try s.eng.queryPoints(arena.allocator(), 1, 0, 1 << 40);
    var live: std.ArrayList(Point) = .empty;
    while (it.next()) |p| try live.append(arena.allocator(), p);
    try testing.expectEqual(@as(usize, 500), live.items.len);
    try s.expectAfterCrash(live.items);
}

test "newest wins: a series takes its points in the order of their WAL records" {
    var s: Store = undefined;
    try s.init();
    defer s.deinit();
    const Writer = struct {
        fn run(eng: *Engine, value: i64) void {
            eng.appendPoints(1, &.{.{ .ts = 1, .value = value }}) catch {};
        }
    };
    // The first writer stops between its WAL record and the memtable.
    const shard = &s.eng.active_mem.load(.acquire).shards[1];
    var threads: [2]std.Thread = undefined;
    {
        shard.mu.lockUncancelable(io);
        defer shard.mu.unlock(io);
        threads[0] = try std.Thread.spawn(.{}, Writer.run, .{ &s.eng, 9 });
        while (s.eng.wal.currentLsn() < 1) try std.Thread.yield();
        threads[1] = try std.Thread.spawn(.{}, Writer.run, .{ &s.eng, 3 });
        for (0..200) |_| {
            if (s.eng.wal.currentLsn() > 1) break;
            try io.sleep(.fromMilliseconds(1), .awake);
        }
        testing.expectEqual(@as(u64, 1), s.eng.wal.currentLsn()) catch |err| {
            shard.mu.unlock(io);
            for (threads) |t| t.join();
            shard.mu.lockUncancelable(io);
            return err;
        };
    }
    for (threads) |t| t.join();
    try s.expect(&.{.{ .ts = 1, .value = 3 }});
    try s.expectAfterCrash(&.{.{ .ts = 1, .value = 3 }});
}
