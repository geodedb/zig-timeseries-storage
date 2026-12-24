// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros

//! The WAL checkpoint of a flush covers exactly the points in its
//! segment, and a failed flush keeps its points (SONNY-8466).

const std = @import("std");
const thread_pool = @import("thread_pool");
const types = @import("types.zig");
const limits = @import("limits.zig");
const engine_mod = @import("engine.zig");
const Engine = engine_mod.Engine;

const Point = types.Point;
const testing = std.testing;

fn ioCtx() std.Io {
    return std.Io.Threaded.global_single_threaded.io();
}

const TestDir = struct {
    tmp: testing.TmpDir,
    path: [:0]u8,

    fn init() !TestDir {
        var tmp = testing.tmpDir(.{ .iterate = true });
        errdefer tmp.cleanup();
        return .{ .tmp = tmp, .path = try tmp.dir.realPathFileAlloc(ioCtx(), ".", testing.allocator) };
    }

    fn deinit(self: *TestDir) void {
        testing.allocator.free(self.path);
        self.tmp.cleanup();
    }

    /// Copy every file as it is now: what a process that stops without
    /// closing the engine leaves behind.
    fn copyFiles(self: *const TestDir) !TestDir {
        var copy = try TestDir.init();
        errdefer copy.deinit();
        var it = self.tmp.dir.iterate();
        while (try it.next(ioCtx())) |entry| {
            if (entry.kind != .file) continue;
            const bytes = try self.tmp.dir.readFileAlloc(ioCtx(), entry.name, testing.allocator, .unlimited);
            defer testing.allocator.free(bytes);
            try copy.tmp.dir.writeFile(ioCtx(), .{ .sub_path = entry.name, .data = bytes });
        }
        return copy;
    }

    /// Occupy the next segment paths so that creating them fails.
    fn blockSegments(self: *const TestDir, first: u64, count: u64) !void {
        for (first..first + count) |id| {
            var buf: [32]u8 = undefined;
            try self.tmp.dir.createDir(ioCtx(), try std.fmt.bufPrint(&buf, "{d}.tsseg", .{id}), .default_dir);
        }
    }

    fn unblockSegments(self: *const TestDir, first: u64, count: u64) !void {
        for (first..first + count) |id| {
            var buf: [32]u8 = undefined;
            try self.tmp.dir.deleteDir(ioCtx(), try std.fmt.bufPrint(&buf, "{d}.tsseg", .{id}));
        }
    }
};

/// Wait until no flush or compaction worker runs or is scheduled.
fn waitIdle(eng: *Engine) void {
    eng.mu.lockUncancelable(eng.io);
    defer eng.mu.unlock(eng.io);
    while ((eng.flushing_mem != null and !eng.flush_failed) or eng.compaction_running or eng.flush_workers_active > 0) {
        eng.done_cv.waitUncancelable(eng.io, &eng.mu);
    }
}

fn expectTimestamps(eng: *Engine, series_id: types.SeriesId, expected: []const i64) !void {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var it = try eng.queryPoints(arena.allocator(), series_id, std.math.minInt(i64), std.math.maxInt(i64));
    for (expected) |ts| {
        const got = it.next() orelse return error.MissingPoint;
        try testing.expectEqual(ts, got.ts);
    }
    try testing.expect(it.next() == null);
}

/// Open the files `dir` holds now and expect `expected` in series 1.
fn expectAfterCrash(dir: *const TestDir, pool: *thread_pool.ThreadPool, expected: []const i64) !void {
    var copy = try dir.copyFiles();
    defer copy.deinit();
    var eng = try Engine.init(testing.allocator, .{ .data_dir = copy.path }, pool);
    defer eng.deinit();
    try expectTimestamps(&eng, 1, expected);
}

fn append(eng: *Engine, ts: i64) !void {
    try eng.appendPoints(1, &.{.{ .ts = ts, .value = ts }});
}

fn flushIgnoringError(eng: *Engine) void {
    eng.flush() catch {};
}

test "flush: a point appended during the flush survives a restart without close" {
    var dir = try TestDir.init();
    defer dir.deinit();
    var pool = try thread_pool.ThreadPool.init(testing.allocator, .{ .max_threads = 1 });
    defer pool.deinit();
    var eng = try Engine.init(testing.allocator, .{ .data_dir = dir.path }, &pool);
    defer eng.deinit();

    try append(&eng, 1);
    // The worker reads every shard: holding one parks it before the
    // segment is written.
    const shard = &eng.active_mem.load(.acquire).shards[2];
    shard.mu.lockUncancelable(ioCtx());
    const flusher = std.Thread.spawn(.{}, flushIgnoringError, .{&eng}) catch |err| {
        shard.mu.unlock(ioCtx());
        return err;
    };
    while (true) {
        eng.mu.lockUncancelable(eng.io);
        const rotated = eng.flushing_mem != null;
        eng.mu.unlock(eng.io);
        if (rotated) break;
        std.Thread.yield() catch {};
    }
    const appended = append(&eng, 2);
    shard.mu.unlock(ioCtx());
    flusher.join();
    try appended;
    waitIdle(&eng);

    try testing.expectEqual(@as(usize, 1), eng.man.segments.items.len);
    try expectAfterCrash(&dir, &pool, &.{ 1, 2 });
}

test "flush: appends racing a rotation survive a restart without close" {
    var pool = try thread_pool.ThreadPool.init(testing.allocator, .{ .max_threads = 1 });
    defer pool.deinit();
    const Writer = struct {
        fn run(e: *Engine, series_id: types.SeriesId, failed: *std.atomic.Value(bool)) void {
            e.appendPoints(series_id, &.{.{ .ts = 1, .value = 0 }}) catch failed.store(true, .release);
        }
    };
    for (0..40) |_| {
        var dir = try TestDir.init();
        defer dir.deinit();
        // With per_call, writers that have their WAL record queue for
        // the sync before they insert. The flush falls into that queue.
        var eng = try Engine.init(testing.allocator, .{ .data_dir = dir.path, .durability_mode = .per_call }, &pool);
        defer eng.deinit();

        try eng.appendPoints(0, &.{.{ .ts = 1, .value = 0 }});
        var failed: std.atomic.Value(bool) = .init(false);
        var threads: [6]std.Thread = undefined;
        for (&threads, 1..) |*t, id| t.* = try std.Thread.spawn(.{}, Writer.run, .{ &eng, @as(types.SeriesId, id), &failed });
        while (eng.wal.currentLsn() < 3) std.Thread.yield() catch {};
        eng.flush() catch failed.store(true, .release);
        for (threads) |t| t.join();
        try testing.expect(!failed.load(.acquire));
        waitIdle(&eng);

        var copy = try dir.copyFiles();
        defer copy.deinit();
        var reopened = try Engine.init(testing.allocator, .{ .data_dir = copy.path }, &pool);
        defer reopened.deinit();
        for (0..threads.len + 1) |id| try expectTimestamps(&reopened, id, &.{1});
    }
}

test "wal: appends after a reopen with an unflushed tail stay recoverable" {
    var dir = try TestDir.init();
    defer dir.deinit();
    var pool = try thread_pool.ThreadPool.init(testing.allocator, .{ .max_threads = 1 });
    defer pool.deinit();
    {
        var eng = try Engine.init(testing.allocator, .{ .data_dir = dir.path }, &pool);
        defer eng.deinit();
        for (1..4) |ts| try append(&eng, @intCast(ts));
    }
    var eng = try Engine.init(testing.allocator, .{ .data_dir = dir.path }, &pool);
    defer eng.deinit();
    try append(&eng, 4);
    try eng.flush();
    waitIdle(&eng);
    try append(&eng, 5);
    try expectAfterCrash(&dir, &pool, &.{ 1, 2, 3, 4, 5 });
}

test "wal: appends stay recoverable when the emptied log lost its sequence" {
    var dir = try TestDir.init();
    defer dir.deinit();
    var pool = try thread_pool.ThreadPool.init(testing.allocator, .{ .max_threads = 1 });
    defer pool.deinit();
    {
        var eng = try Engine.init(testing.allocator, .{ .data_dir = dir.path }, &pool);
        defer eng.deinit();
        for (1..4) |ts| try append(&eng, @intCast(ts));
        try eng.flush();
    }
    // A stop between the log rewrite and the sidecar write leaves this.
    try dir.tmp.dir.deleteFile(ioCtx(), "ts.wal.ckpt");
    var eng = try Engine.init(testing.allocator, .{ .data_dir = dir.path }, &pool);
    defer eng.deinit();
    try append(&eng, 4);
    try expectAfterCrash(&dir, &pool, &.{ 1, 2, 3, 4 });
}

test "flush: a failed flush keeps its points readable and recoverable" {
    var dir = try TestDir.init();
    defer dir.deinit();
    var pool = try thread_pool.ThreadPool.init(testing.allocator, .{ .max_threads = 1 });
    defer pool.deinit();
    var eng = try Engine.init(testing.allocator, .{ .data_dir = dir.path }, &pool);
    defer eng.deinit();

    const next = eng.man.next_segment_id;
    try dir.blockSegments(next, 8);
    try append(&eng, 1);
    flushIgnoringError(&eng);
    waitIdle(&eng);
    try testing.expect(eng.lastBackgroundError() != null);
    try expectTimestamps(&eng, 1, &.{1});

    try append(&eng, 2);
    try expectTimestamps(&eng, 1, &.{ 1, 2 });
    try expectAfterCrash(&dir, &pool, &.{ 1, 2 });

    try dir.unblockSegments(next, 8);
    try eng.flush();
    waitIdle(&eng);
    try testing.expectEqual(@as(usize, 0), eng.active_mem.load(.acquire).point_count.load(.acquire));
    try append(&eng, 3);
    try expectTimestamps(&eng, 1, &.{ 1, 2, 3 });
    try expectAfterCrash(&dir, &pool, &.{ 1, 2, 3 });
}

test "flush: appends are refused once both memtables are full" {
    var dir = try TestDir.init();
    defer dir.deinit();
    var pool = try thread_pool.ThreadPool.init(testing.allocator, .{ .max_threads = 1 });
    defer pool.deinit();
    var eng = try Engine.init(testing.allocator, .{ .data_dir = dir.path, .max_memtable_points = 4 }, &pool);
    defer eng.deinit();

    const next = eng.man.next_segment_id;
    try dir.blockSegments(next, 40);
    var accepted: i64 = 0;
    while (accepted < 20) : (accepted += 1) append(&eng, accepted + 1) catch |err| {
        try testing.expectEqual(@as(anyerror, error.FlushFailed), @as(anyerror, err));
        break;
    };
    // One memtable retained, one filled: no accepted point is dropped
    // and no refused point is written.
    try testing.expectEqual(@as(i64, 8), accepted);
    try testing.expectError(error.FlushFailed, append(&eng, 9));
    try testing.expectError(error.FlushFailed, eng.flush());
    waitIdle(&eng);
    try expectTimestamps(&eng, 1, &.{ 1, 2, 3, 4, 5, 6, 7, 8 });
    try expectAfterCrash(&dir, &pool, &.{ 1, 2, 3, 4, 5, 6, 7, 8 });

    try dir.unblockSegments(next, 40);
    try append(&eng, 9);
    try eng.flush();
    waitIdle(&eng);
    try expectTimestamps(&eng, 1, &.{ 1, 2, 3, 4, 5, 6, 7, 8, 9 });
    try expectAfterCrash(&dir, &pool, &.{ 1, 2, 3, 4, 5, 6, 7, 8, 9 });
}

test "engine: close with a retained memtable leaves its points in the WAL" {
    var dir = try TestDir.init();
    defer dir.deinit();
    var pool = try thread_pool.ThreadPool.init(testing.allocator, .{ .max_threads = 1 });
    defer pool.deinit();
    {
        var eng = try Engine.init(testing.allocator, .{ .data_dir = dir.path }, &pool);
        defer eng.deinit();
        try dir.blockSegments(eng.man.next_segment_id, 4);
        try append(&eng, 1);
        flushIgnoringError(&eng);
    }
    var eng = try Engine.init(testing.allocator, .{ .data_dir = dir.path }, &pool);
    defer eng.deinit();
    try expectTimestamps(&eng, 1, &.{1});
}

test "engine: compaction keeps every point when an allocation fails" {
    var pool = try thread_pool.ThreadPool.init(testing.allocator, .{ .max_threads = 1 });
    defer pool.deinit();
    var fail_after: usize = 0;
    while (true) : (fail_after += 1) {
        var dir = try TestDir.init();
        defer dir.deinit();
        var failing = std.testing.FailingAllocator.init(testing.allocator, .{});
        var eng = try Engine.init(failing.allocator(), .{ .data_dir = dir.path }, &pool);
        defer eng.deinit();
        for (1..3) |ts| {
            try append(&eng, @intCast(ts));
            try eng.flush();
        }
        waitIdle(&eng);

        failing.fail_index = failing.alloc_index + fail_after;
        const result = eng.compactAll();
        failing.fail_index = std.math.maxInt(usize);
        if (result) |_| {} else |err| try testing.expectEqual(@as(anyerror, error.OutOfMemory), @as(anyerror, err));
        try expectTimestamps(&eng, 1, &.{ 1, 2 });
        if (!failing.has_induced_failure) break;
    }
    try testing.expect(fail_after > 10);
}

test "flush: a series with more points than one block holds" {
    var dir = try TestDir.init();
    defer dir.deinit();
    var pool = try thread_pool.ThreadPool.init(testing.allocator, .{ .max_threads = 1 });
    defer pool.deinit();
    var eng = try Engine.init(testing.allocator, .{ .data_dir = dir.path }, &pool);
    defer eng.deinit();

    const total = limits.MAX_POINTS_PER_BLOCK_ABSOLUTE + 5000;
    var batch: [5000]Point = undefined;
    var next: usize = 0;
    while (next < total) {
        const n = @min(batch.len, total - next);
        for (batch[0..n], next..) |*p, i| p.* = .{ .ts = @intCast(i), .value = @intCast(i) };
        try eng.appendPoints(1, batch[0..n]);
        next += n;
    }
    try eng.flush();
    waitIdle(&eng);
    try testing.expectEqual(@as(usize, 1), eng.man.segments.items.len);

    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var it = try eng.queryPoints(arena.allocator(), 1, 0, std.math.maxInt(i64));
    for (0..total) |i| try testing.expectEqual(@as(i64, @intCast(i)), (it.next() orelse return error.MissingPoint).ts);
    try testing.expect(it.next() == null);
}
