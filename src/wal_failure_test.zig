// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros

//! An engine whose WAL refuses further records after an error (SONNY-8466).

const std = @import("std");
const testing = std.testing;
const thread_pool = @import("thread_pool");
const Engine = @import("engine.zig").Engine;
const EngineConfig = @import("engine.zig").EngineConfig;
const types = @import("types.zig");

const io = std.Io.Threaded.global_single_threaded.io();

fn expectSeries(eng: *Engine, count: i64) !void {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const it = try eng.queryPoints(arena.allocator(), 1, 0, 1000);
    var ts: i64 = 0;
    while (it.next()) |pt| : (ts += 1) try testing.expectEqual(types.Point{ .ts = ts, .value = ts }, pt);
    try testing.expectEqual(count, ts);
}

test "WAL failure: appends are refused, a flush keeps every accepted point" {
    for ([_]?[32]u8{ null, @splat(5) }) |key| {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        const path = try tmp.dir.realPathFileAlloc(io, ".", testing.allocator);
        defer testing.allocator.free(path);
        var pool = try thread_pool.ThreadPool.init(testing.allocator, .{ .max_threads = 1 });
        defer pool.deinit();
        const config: EngineConfig = .{ .data_dir = path, .encryption_key = key, .durability_mode = .per_call };
        {
            var eng = try Engine.init(testing.allocator, config, &pool);
            defer eng.deinit();
            for (0..3) |ts| try eng.appendPoints(1, &.{.{ .ts = @intCast(ts), .value = @intCast(ts) }});
            // What the log does after a sync that failed.
            const file = eng.wal.inner.file;
            eng.wal.inner.poisoned = true;
            defer file.close(io); // the log no longer does

            const late = [_]types.Point{.{ .ts = 3, .value = 3 }};
            for (0..2) |_| try testing.expectError(error.WalPoisoned, eng.appendPoints(1, &late));
            try testing.expectError(error.WalPoisoned, eng.sync());
            try expectSeries(&eng, 3);

            try eng.flush();
            try expectSeries(&eng, 3);
            try testing.expectError(error.WalPoisoned, eng.appendPoints(1, &late));
        }
        for (3..5) |ts| {
            var eng = try Engine.init(testing.allocator, config, &pool);
            defer eng.deinit();
            try expectSeries(&eng, @intCast(ts));
            try eng.appendPoints(1, &.{.{ .ts = @intCast(ts), .value = @intCast(ts) }});
            try expectSeries(&eng, @intCast(ts + 1));
        }
    }
}
