// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros

//! Copies of a store in use, and what `restore` takes for a backup
//! (SONNY-8466).

const std = @import("std");
const testing = std.testing;
const thread_pool = @import("thread_pool");
const backup = @import("backup.zig");
const Engine = @import("engine.zig").Engine;
const EngineConfig = @import("engine.zig").EngineConfig;

const io = std.Io.Threaded.global_single_threaded.io();
const key: [32]u8 = @splat(0x42);

const Dirs = struct {
    tmp: testing.TmpDir,
    root: [:0]u8,
    pool: thread_pool.ThreadPool,

    fn init(self: *Dirs) !void {
        self.tmp = testing.tmpDir(.{});
        errdefer self.tmp.cleanup();
        self.root = try self.tmp.dir.realPathFileAlloc(io, ".", testing.allocator);
        errdefer testing.allocator.free(self.root);
        self.pool = try thread_pool.ThreadPool.init(testing.allocator, .{ .max_threads = 2 });
    }

    fn deinit(self: *Dirs) void {
        self.pool.deinit();
        testing.allocator.free(self.root);
        self.tmp.cleanup();
    }

    /// `name` below the root; free with `testing.allocator`.
    fn path(self: *Dirs, comptime fmt: []const u8, args: anytype) ![]u8 {
        return std.fmt.allocPrint(testing.allocator, "{s}/" ++ fmt, .{self.root} ++ args);
    }

    fn open(self: *Dirs, dir: []const u8, encryption_key: ?[32]u8, max_points: usize) !Engine {
        try std.Io.Dir.cwd().createDirPath(io, dir);
        return Engine.init(testing.allocator, .{
            .data_dir = dir,
            .encryption_key = encryption_key,
            .max_memtable_points = max_points,
        }, &self.pool);
    }
};

fn countPoints(eng: *Engine) !i64 {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const it = try eng.queryPoints(arena.allocator(), 1, 0, std.math.maxInt(i64));
    var n: i64 = 0;
    while (it.next()) |pt| {
        // Every point up to the last one is there.
        try testing.expectEqual(n, pt.ts);
        n += 1;
    }
    return n;
}

const Writer = struct {
    eng: *Engine,
    written: std.atomic.Value(i64) = .init(0),
    stop: std.atomic.Value(bool) = .init(false),
    failed: std.atomic.Value(bool) = .init(false),

    fn run(self: *Writer) void {
        var ts: i64 = 0;
        while (!self.stop.load(.acquire)) : (ts += 1) {
            self.eng.appendPoints(1, &.{.{ .ts = ts, .value = ts }}) catch {
                self.failed.store(true, .release);
                return;
            };
            self.written.store(ts + 1, .release);
        }
    }
};

fn testSnapshotInUse(encryption_key: ?[32]u8) !void {
    var d: Dirs = undefined;
    try d.init();
    defer d.deinit();
    const src = try d.path("src", .{});
    defer testing.allocator.free(src);
    var eng = try d.open(src, encryption_key, 20);
    defer eng.deinit();
    var writer = Writer{ .eng = &eng };
    const thread = try std.Thread.spawn(.{}, Writer.run, .{&writer});
    defer {
        writer.stop.store(true, .release);
        thread.join();
    }
    for (0..25) |i| {
        const dst = try d.path("snap{d}", .{i});
        defer testing.allocator.free(dst);
        while (writer.written.load(.acquire) < 50 * i) try std.Thread.yield();
        const before = writer.written.load(.acquire);
        try backup.snapshot(testing.allocator, &eng, dst);
        var copy = try d.open(dst, encryption_key, 1000);
        defer copy.deinit();
        try testing.expect(try countPoints(&copy) >= before);
    }
    try testing.expect(!writer.failed.load(.acquire));
}

test "backup in use: a snapshot has every point appended before it" {
    try testSnapshotInUse(null);
}

test "backup in use: a snapshot of an encrypted store has every point appended before it" {
    try testSnapshotInUse(key);
}

test "backup restore: a directory without a manifest is no backup" {
    var d: Dirs = undefined;
    try d.init();
    defer d.deinit();
    const src = try d.path("empty", .{});
    defer testing.allocator.free(src);
    const dst = try d.path("dst", .{});
    defer testing.allocator.free(dst);
    try std.Io.Dir.cwd().createDirPath(io, src);
    try testing.expectError(error.InvalidBackupSource, backup.restore(testing.allocator, src, dst));
}

test "backup restore: a damaged manifest slot is refused" {
    var d: Dirs = undefined;
    try d.init();
    defer d.deinit();
    const src = try d.path("src", .{});
    defer testing.allocator.free(src);
    const dst = try d.path("dst", .{});
    defer testing.allocator.free(dst);
    {
        var eng = try d.open(src, null, 100);
        defer eng.deinit();
        for (0..3) |ts| {
            try eng.appendPoints(1, &.{.{ .ts = @intCast(ts), .value = 1 }});
            try eng.flush();
        }
    }
    for ([_][]const u8{ "src/manifest.a", "src/manifest.b" }) |slot| {
        const good = try d.tmp.dir.readFileAlloc(io, slot, testing.allocator, .unlimited);
        defer testing.allocator.free(good);
        try d.tmp.dir.writeFile(io, .{ .sub_path = slot, .data = good[0 .. good.len / 2] });
        try testing.expectError(error.InvalidBackupSource, backup.restore(testing.allocator, src, dst));
        try d.tmp.dir.writeFile(io, .{ .sub_path = slot, .data = good });
    }
    try backup.restore(testing.allocator, src, dst);
    var eng = try d.open(dst, null, 100);
    defer eng.deinit();
    try testing.expectEqual(3, try countPoints(&eng));
}

test "backup restore: an encrypted store with its key" {
    var d: Dirs = undefined;
    try d.init();
    defer d.deinit();
    const src = try d.path("src", .{});
    defer testing.allocator.free(src);
    const dst = try d.path("dst", .{});
    defer testing.allocator.free(dst);
    {
        var eng = try d.open(src, key, 100);
        defer eng.deinit();
        try eng.appendPoints(1, &.{.{ .ts = 0, .value = 1 }});
        try eng.flush();
        try eng.appendPoints(1, &.{.{ .ts = 1, .value = 1 }});
    }
    try testing.expectError(error.DecryptionFailed, backup.restore(testing.allocator, src, dst));
    try testing.expectError(error.DecryptionFailed, backup.restoreWithKey(testing.allocator, src, dst, @splat(1)));
    try backup.restoreWithKey(testing.allocator, src, dst, key);
    var eng = try d.open(dst, key, 100);
    defer eng.deinit();
    try testing.expectEqual(2, try countPoints(&eng));
}

test "holdFiles: a flush publishes after the release" {
    var d: Dirs = undefined;
    try d.init();
    defer d.deinit();
    const src = try d.path("src", .{});
    defer testing.allocator.free(src);
    var eng = try d.open(src, null, 100);
    defer eng.deinit();
    try eng.appendPoints(1, &.{.{ .ts = 0, .value = 1 }});
    const Flush = struct {
        fn run(e: *Engine, done: *std.atomic.Value(bool)) void {
            e.flush() catch {};
            done.store(true, .release);
        }
    };
    var done = std.atomic.Value(bool).init(false);
    eng.holdFiles();
    const thread = try std.Thread.spawn(.{}, Flush.run, .{ &eng, &done });
    try io.sleep(.fromMilliseconds(50), .awake);
    const early = done.load(.acquire) or eng.man.segments.items.len != 0;
    // Appends and queries go on.
    const append_result = eng.appendPoints(1, &.{.{ .ts = 1, .value = 1 }});
    const count = countPoints(&eng);
    eng.releaseFiles();
    thread.join();
    try testing.expect(!early);
    try append_result;
    try testing.expectEqual(2, try count);
    try testing.expectEqual(1, eng.man.segments.items.len);
}
