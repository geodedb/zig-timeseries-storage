// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros

//! A store compared with a model, across power losses at random moments
//! (SONNY-8466).
//!
//! Each run takes one store through several lives. A life opens it, appends
//! new points and corrections to a few series, flushes, compacts and
//! queries, until `disk_shim.zig` cuts the power at a random change to the
//! disk. The next life must open, and hold exactly the state after some
//! number of the appends made: at least those that were reported durable, and
//! never one without all of those before it.

const std = @import("std");
const testing = std.testing;
const lib = @import("timeseries_storage");
const thread_pool = @import("thread_pool");
const options = @import("options");
const Point = lib.types.Point;

extern fn disk_start(path: [*:0]const u8, count: u64, seed: u64) void;
extern fn disk_is_dead() bool;
extern fn disk_power_loss() void;

const gpa = testing.allocator;
const io = std.Io.Threaded.global_single_threaded.io();

const series_count = 3;
const State = [series_count]std.AutoArrayHashMapUnmanaged(i64, i64);

const Append = struct { series: usize, points: [8]Point, len: usize };

const Run = struct {
    random: std.Random,
    config: lib.EngineConfig,
    /// What the store held when this life began.
    state: State = @splat(.empty),
    /// What it holds now.
    current: State = @splat(.empty),
    /// The appends of this life, the last one possibly failed.
    appends: std.ArrayList(Append) = .empty,
    /// How many of them must survive.
    durable: usize = 0,

    fn deinit(self: *Run) void {
        for (&self.state, &self.current) |*a, *b| {
            a.deinit(gpa);
            b.deinit(gpa);
        }
        self.appends.deinit(gpa);
    }

    fn apply(state: *State, append: Append) !void {
        for (append.points[0..append.len]) |pt| try state[append.series].put(gpa, pt.ts, pt.value);
    }

    fn matches(state: *State, eng: *lib.Engine, from: i64, to: i64) !bool {
        var arena = std.heap.ArenaAllocator.init(gpa);
        defer arena.deinit();
        for (state, 0..) |*expected, series| {
            var count: usize = 0;
            for (expected.keys()) |ts| count += @intFromBool(ts >= from and ts <= to);
            const it = try eng.queryPoints(arena.allocator(), series, from, to);
            var last: ?i64 = null;
            while (it.next()) |pt| {
                if (last) |l| if (pt.ts <= l) return false;
                last = pt.ts;
                if (count == 0) return false;
                count -= 1;
                if (expected.get(pt.ts) != pt.value) return false;
            }
            if (count != 0) return false;
        }
        return true;
    }

    /// Find out how much of the last life is left, and go on from there.
    fn settle(self: *Run, eng: *lib.Engine) !void {
        for (self.appends.items[0..self.durable]) |a| try apply(&self.state, a);
        const all = .{ std.math.minInt(i64), std.math.maxInt(i64) };
        for (self.appends.items[self.durable..]) |a| {
            if (try matches(&self.state, eng, all[0], all[1])) break;
            try apply(&self.state, a);
        } else if (!try matches(&self.state, eng, all[0], all[1])) {
            try self.describe(eng);
            return error.StateNotInHistory;
        }
        self.appends.clearRetainingCapacity();
        self.durable = 0;
        for (&self.state, &self.current) |*from, *to| {
            to.deinit(gpa);
            to.* = .empty;
            to.* = try from.clone(gpa);
        }
    }

    /// Print how the store differs from the state after all appends.
    fn describe(self: *Run, eng: *lib.Engine) !void {
        std.debug.print("{d} appends, {d} of them durable, {t}, encrypted: {}\n", .{
            self.appends.items.len, self.durable, self.config.durability_mode, self.config.encryption_key != null,
        });
        var arena = std.heap.ArenaAllocator.init(gpa);
        defer arena.deinit();
        for (&self.state, 0..) |*expected, series| {
            const it = try eng.queryPoints(arena.allocator(), series, std.math.minInt(i64), std.math.maxInt(i64));
            var found: std.AutoArrayHashMapUnmanaged(i64, i64) = .empty;
            while (it.next()) |pt| try found.put(arena.allocator(), pt.ts, pt.value);
            for (expected.keys(), expected.values()) |ts, value| {
                if (found.get(ts) == value) continue;
                std.debug.print("series {d}, ts {d}: {?d}, expected {d} of append", .{ series, ts, found.get(ts), value });
                for (self.appends.items, 0..) |a, i| {
                    for (a.points[0..a.len]) |pt| if (a.series == series and pt.ts == ts) std.debug.print(" {d} ({d})", .{ i, pt.value });
                }
                std.debug.print("\n", .{});
            }
            for (found.keys()) |ts| if (!expected.contains(ts)) std.debug.print("series {d}, ts {d}: not expected\n", .{ series, ts });
        }
    }

    fn appendRandom(self: *Run, eng: *lib.Engine) !void {
        const r = self.random;
        var a: Append = .{ .series = r.uintLessThan(usize, series_count), .points = undefined, .len = r.intRangeAtMost(usize, 1, 8) };
        // Few enough timestamps that many of them are written again.
        for (&a.points) |*pt| pt.* = .{ .ts = r.intRangeAtMost(i64, -200, 200), .value = r.int(i64) >> 1 };
        try self.appends.append(gpa, a);
        try eng.appendPoints(a.series, a.points[0..a.len]);
        try apply(&self.current, a);
        if (self.config.durability_mode == .per_call) self.durable = self.appends.items.len;
    }

    fn step(self: *Run, eng: *lib.Engine) !void {
        switch (self.random.uintLessThan(u32, 100)) {
            0...89 => try self.appendRandom(eng),
            90...93 => {
                try eng.flush();
                self.durable = self.appends.items.len;
            },
            94...95 => {
                try eng.sync();
                self.durable = self.appends.items.len;
            },
            96...97 => try eng.compactAll(),
            else => {
                const from = self.random.intRangeAtMost(i64, -200, 200);
                if (!try matches(&self.current, eng, from, from + 50)) return error.WrongQueryResult;
            },
        }
    }

    fn live(self: *Run, eng: *lib.Engine) !void {
        for (0..self.random.intRangeAtMost(usize, 50, 600)) |_| {
            self.step(eng) catch |err| {
                if (disk_is_dead() and err != error.WrongQueryResult) return;
                return err;
            };
            if (disk_is_dead()) return;
        }
    }
};

fn runStore(seed: u64) !void {
    var prng = std.Random.DefaultPrng.init(seed);
    const random = prng.random();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(path);
    var pool = try thread_pool.ThreadPool.init(gpa, .{ .max_threads = 2 });
    defer pool.deinit();
    var run: Run = .{ .random = random, .config = .{
        .data_dir = path,
        .max_memtable_points = random.intRangeAtMost(usize, 20, 400),
        .durability_mode = if (random.boolean()) .per_call else .batch,
        .encryption_key = if (random.boolean()) @splat(7) else null,
    } };
    defer run.deinit();
    for (0..random.intRangeAtMost(usize, 3, 12)) |_| {
        disk_start(path, random.uintLessThan(u64, if (random.boolean()) 20 else 1500), random.int(u64));
        defer disk_power_loss();
        var eng = lib.Engine.init(gpa, run.config, &pool) catch |err| {
            if (disk_is_dead()) continue;
            return err;
        };
        defer eng.deinit();
        try run.settle(&eng);
        try run.live(&eng);
    }
    var eng = try lib.Engine.init(gpa, run.config, &pool);
    defer eng.deinit();
    try run.settle(&eng);
}

test "crash model" {
    var seed: u64 = options.seed orelse seed: {
        var bytes: [8]u8 = undefined;
        io.random(&bytes);
        break :seed std.mem.readInt(u64, &bytes, .little);
    };
    for (0..options.runs) |_| {
        runStore(seed) catch |err| {
            std.debug.print("crash model: {s} with -Dcrash-runs=1 -Dcrash-seed={d}\n", .{ @errorName(err), seed });
            return err;
        };
        seed +%= 1;
    }
}
