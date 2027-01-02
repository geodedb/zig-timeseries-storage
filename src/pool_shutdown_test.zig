// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros

//! An engine whose thread pool is shut down before it (SONNY-8466).

const std = @import("std");
const testing = std.testing;
const thread_pool = @import("thread_pool");
const Engine = @import("engine.zig").Engine;

const io = std.Io.Threaded.global_single_threaded.io();

/// Occupies the only worker of a pool until `release`.
const Blocker = struct {
    running: std.atomic.Value(bool) = .init(false),
    released: std.atomic.Value(bool) = .init(false),

    fn run(ctx: *anyopaque, _: *thread_pool.TaskContext) void {
        const self: *Blocker = @ptrCast(@alignCast(ctx));
        self.running.store(true, .release);
        while (!self.released.load(.acquire)) std.Thread.yield() catch {};
    }

    fn start(self: *Blocker, pool: *thread_pool.ThreadPool) !void {
        _ = try pool.submit(run, self, .{});
        while (!self.running.load(.acquire)) try std.Thread.yield();
    }

    /// Cancels what is queued while the worker is still occupied.
    fn cancelPool(self: *Blocker, pool: *thread_pool.ThreadPool) !void {
        const Shutdown = struct {
            fn run(p: *thread_pool.ThreadPool) void {
                p.shutdown(.cancel_pending, null) catch {};
            }
        };
        const thread = try std.Thread.spawn(.{}, Shutdown.run, .{pool});
        while (pool.statsSnapshot().cancelled == 0) try std.Thread.yield();
        self.released.store(true, .release);
        thread.join();
    }
};

const Setup = struct {
    tmp: testing.TmpDir,
    path: [:0]u8,
    pool: thread_pool.ThreadPool,
    eng: Engine,

    fn init(self: *Setup) !void {
        self.tmp = testing.tmpDir(.{});
        errdefer self.tmp.cleanup();
        self.path = try self.tmp.dir.realPathFileAlloc(io, ".", testing.allocator);
        errdefer testing.allocator.free(self.path);
        self.pool = try thread_pool.ThreadPool.init(testing.allocator, .{ .max_threads = 1 });
        errdefer self.pool.deinit();
        self.eng = try Engine.init(testing.allocator, .{ .data_dir = self.path, .max_memtable_points = 2 }, &self.pool);
    }

    fn deinit(self: *Setup) void {
        self.pool.deinit();
        testing.allocator.free(self.path);
        self.tmp.cleanup();
    }

    fn put(self: *Setup, ts: i64) !void {
        try self.eng.appendPoints(1, &.{.{ .ts = ts, .value = ts }});
    }

    /// What a new engine finds after `eng` is closed.
    fn expectReopened(self: *Setup, count: i64) !void {
        var pool = try thread_pool.ThreadPool.init(testing.allocator, .{ .max_threads = 1 });
        defer pool.deinit();
        var eng = try Engine.init(testing.allocator, .{ .data_dir = self.path }, &pool);
        defer eng.deinit();
        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        const it = try eng.queryPoints(arena.allocator(), 1, 0, 1000);
        var ts: i64 = 0;
        while (it.next()) |pt| : (ts += 1) try testing.expectEqual(ts, pt.ts);
        try testing.expectEqual(count, ts);
    }
};

test "pool shutdown: closing an engine whose flush was cancelled" {
    var s: Setup = undefined;
    try s.init();
    defer s.deinit();
    var blocker: Blocker = .{};
    try blocker.start(&s.pool);
    for (0..2) |ts| try s.put(@intCast(ts)); // the second one submits a flush
    try blocker.cancelPool(&s.pool);
    s.eng.deinit();
    try s.expectReopened(2);
}

test "pool shutdown: a flush that waits is told" {
    var s: Setup = undefined;
    try s.init();
    defer s.deinit();
    var blocker: Blocker = .{};
    try blocker.start(&s.pool);
    const Flush = struct {
        fn run(eng: *Engine, result: *anyerror!void) void {
            result.* = eng.flush();
        }
    };
    try s.put(0);
    var result: anyerror!void = {};
    const thread = try std.Thread.spawn(.{}, Flush.run, .{ &s.eng, &result });
    while (s.pool.statsSnapshot().queue_depth_current == 0) try std.Thread.yield();
    try blocker.cancelPool(&s.pool);
    thread.join();
    try testing.expectError(error.FlushFailed, result);
    try testing.expectEqual(error.TaskCancelled, s.eng.lastBackgroundError().?);
    // Nothing runs any more, nothing is lost and nothing hangs.
    try testing.expect(std.meta.isError(s.eng.flush()));
    try s.put(1);
    if (s.put(2)) |_| {} else |_| {}
    s.eng.deinit();
    try s.expectReopened(3);
}

test "pool shutdown: a cancelled compaction" {
    var s: Setup = undefined;
    try s.init();
    defer s.deinit();
    for (0..3) |ts| {
        try s.put(@intCast(ts));
        try s.eng.flush();
    }
    // The flush of the fourth level-0 segment submits a compaction, which
    // then waits behind the blocker.
    var blocker: Blocker = .{};
    s.eng.holdFiles();
    try s.put(3);
    try s.put(4);
    _ = try s.pool.submit(Blocker.run, &blocker, .{});
    s.eng.releaseFiles();
    while (!blocker.running.load(.acquire)) try std.Thread.yield();
    try testing.expect(s.eng.compaction_running);
    try blocker.cancelPool(&s.pool);
    try s.eng.compactAll();
    try testing.expectEqual(1, s.eng.man.segments.items.len);
    s.eng.deinit();
    try s.expectReopened(5);
}
