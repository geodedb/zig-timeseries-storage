// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros

//! Queries on encrypted segments with several series. The stores below were
//! written by v0.2.27: series 1 to 3, two flushes each, one of them compacted.

const std = @import("std");
const testing = std.testing;
const thread_pool = @import("thread_pool");
const engine = @import("engine.zig");
const segment = @import("segment.zig");
const types = @import("types.zig");

const key: [32]u8 = @splat(0x42);

const File = struct { name: []const u8, hex: []const u8 };

const flushed_store = [_]File{
    .{ .name = "1.tsseg", .hex = "545353454730303301000000000000000000000000000000010000000000000002000000000000000200000065000000000000006600000000000000cb000000" ++
        "000000000000000000000000650000000000000066000000000000001a000000000000004f0821d1c9addd44b53a8d73cee9065472dfcbb28343515e6904614d" ++
        "53e928f40117fe1bcf5a7d043ae27a163ea52effcf4dce7f3e43020000000000000000000000000000000100000000000000020000000000000002000000c900" ++
        "000000000000ca0000000000000093010000000000000000000000000000c900000000000000ca000000000000001a00000000000000fa5b8c3a5e16c10ca57a" ++
        "dba1c4209799c8aa4c5d38ca6a4af9c1af66344a94c547b3dd6bb134411de09105a1434df8d822bdf89c4de90300000000000000000000000000000001000000" ++
        "000000000200000000000000020000002d010000000000002e010000000000005b0200000000000000000000000000002d010000000000002e01000000000000" ++
        "1a00000000000000208063c0fc91aad3539c55cadfc98132d592297a1232f8645272d3c98a35ed73bc9e084bd75dea4349cd05a79ca2208d097438a94b710300" ++
        "000001000000000000000000000000000000080000000000000001000000020000000000000000000000000000009a0000000000000001000000030000000000" ++
        "000000000000000000002c0100000000000001000000773bede3be010000000000000a09094745534554" },
    .{ .name = "2.tsseg", .hex = "5453534547303033010000000000000000000000000000000b000000000000000c00000000000000020000006f000000000000007000000000000000df000000" ++
        "0000000000000000000000006f0000000000000070000000000000001a0000000000000093993ac95d7ead00aea0e9b7152d8b0d8c672af16ad6efc59e1633f7" ++
        "4ef542c6a20b0a0cc16a663c955d33806a671ea9e716bb6b3065020000000000000000000000000000000b000000000000000c0000000000000002000000d300" ++
        "000000000000d400000000000000a7010000000000000000000000000000d300000000000000d4000000000000001a000000000000005628213034e1918dc89a" ++
        "d630ddbc6a80266b26d54aa3cf889c5b9e267de7ed0146eb4ca122d5031e108ead70fd8a9709105b1d9a1169030000000000000000000000000000000b000000" ++
        "000000000c0000000000000002000000370100000000000038010000000000006f02000000000000000000000000000037010000000000003801000000000000" ++
        "1a00000000000000b52d9e5257cd9d6b194b1b0f6c09880342f5bcdec179b3b3b1aab95f03d1247bd5ea6dcd8f4c823c6e5e502356ec54267b4c59d4b4ef0300" ++
        "000001000000000000000000000000000000080000000000000001000000020000000000000000000000000000009a0000000000000001000000030000000000" ++
        "000000000000000000002c0100000000000001000000773bede3be010000000000000a09094745534554" },
    .{ .name = "manifest.a", .hex = "54534d4e46303032000000000000000000000000000000000200000000000000f45dab886138834c358c04bd8e000000c2401cc668988be1190516ccbea1693c" ++
        "ee55c06325680996cdba9415596844cbaa3c461ad0b68c0a775f3a9122bb637b6af56884f05d116868fb5c8a8ea82b2228d1ae80a7cc5fdec5b2442087f181e0" ++
        "78184a0f2a6625b344ac78cc99d37ef2017fdbca8068c6caaf2eb98d75f7a8ab0f8369b1c52dc139f0daa3e9cffd53a8f9a9fc60676f405902e19346113f53e5" ++
        "bf91d0ec3e51add8a158452e5454e3c9ddd3" },
    .{ .name = "manifest.b", .hex = "54534d4e463030320000000000000000000000000000000001000000000000003feb1f0217ba69a6681b9d9c6d000000f7a72121a0b9d4a9fc1dda88dfc7a10d" ++
        "1790f1f6f9dd281b4cb65f0825599d92c4b01ae7713e24b1bffe43fc8211f67f385224e9189d10137682000977ca1ec2371294174972969f5c52bdb6cab264af" ++
        "d73837481feef31c2ee1bd0cb1497efa70421962c781795dde396036054de2bf8b2fece0e9a537b2f130aac5c8090ca5c3" },
    .{ .name = "ts.uuid", .hex = "00000000000000000000000000000000" },
};

const compacted_store = [_]File{
    .{ .name = "3.tsseg", .hex = "54535345473030330200000000000000000000000000000001000000000000000c0000000000000004000000c900000000000000d4000000000000003a030000" ++
        "000000000000000000000000c900000000000000d4000000000000002d00000000000000afd71403325634c8b42230f4b07a240414715a13527316d42d56432f" ++
        "b7f911999fefb1ed6ae00262c7a4443934be6cd35c9f21f8d6fc31db609dcf3629839d596a07c69223a59b9b9601000000000000000000000000000000010000" ++
        "00000000000c000000000000000400000065000000000000007000000000000000aa010000000000000000000000000000650000000000000070000000000000" ++
        "002d00000000000000a6ebd1a12e6fbdb672cf68512c23070369a8f9aa6961c64abdaca575e44ba58f899e47693b70222c6227c031b48a93424dcfc7e49ed26c" ++
        "747d2fa68ff3b2585998ecda9d3ca8d07b4f0300000000000000000000000000000001000000000000000c00000000000000040000002d010000000000003801" ++
        "000000000000ca0400000000000000000000000000002d0100000000000038010000000000002d0000000000000055c3d5dbe54f776cafb9175c72d504a92b75" ++
        "c871f10cded0a3623e7f2662b20dc68329927165453ddf847b0821bc71730f41af648d6a90feb860939ab8d1a901cc3fbf6b43a67cad1d030000000100000000" ++
        "0000000000000000000000ad00000000000000010000000200000000000000000000000000000008000000000000000100000003000000000000000000000000" ++
        "000000520100000000000001000000403caf14f7010000000000000a09094745534554" },
    .{ .name = "manifest.a", .hex = "54534d4e4630303200000000000000000000000000000000020000000000000026712ec9671490885661f3598e0000004f355497bf8011aa063c570449eba112" ++
        "a72cd73cbc03eeb4a08139d275a95ca071ab358153bcbdfc18e70cdefaa87549ff4bba1aa9ba6629d9fecdf05d7d746bb305a2a5fd389e8e8acd54adc73a8507" ++
        "7f30f1dcbed960ad03e5421a13d2f6f6a6c0c1169ce0393463b3d5144abeaacdc8c78644a0d7bba0f5777b96dad8660b7902390bc2c3597a54d45126021e4834" ++
        "bdecab45a7193be047d17a16744ebf62a88f" },
    .{ .name = "manifest.b", .hex = "54534d4e463030320000000000000000000000000000000003000000000000006a81a9bf3fa150b20adeeb816d000000a3ae3382344524564a84cccdde640ca9" ++
        "1a6a23089d559cfa52ebd11fef167f071d8445e1773efea315959221f8167112dbb10584c752bc7f046b11b431675d24d0d433071c037917d1dde3eace1bef7b" ++
        "b18488dbd249f194c7f4d390094bb1fb8d54f24a17515e7b3feceaf7f5f333add54e68d8beef1c17eaba53e2fba5026137" },
    .{ .name = "ts.uuid", .hex = "00000000000000000000000000000000" },
};

const Dir = struct {
    tmp: testing.TmpDir,
    path: [:0]u8,

    fn init() !Dir {
        var tmp = testing.tmpDir(.{});
        errdefer tmp.cleanup();
        return .{ .tmp = tmp, .path = try tmp.dir.realPathFileAlloc(testing.io, ".", testing.allocator) };
    }

    fn deinit(self: *Dir) void {
        testing.allocator.free(self.path);
        self.tmp.cleanup();
    }

    fn write(self: *Dir, files: []const File) !void {
        for (files) |f| {
            var buf: [1024]u8 = undefined;
            try self.tmp.dir.writeFile(testing.io, .{ .sub_path = f.name, .data = try std.fmt.hexToBytes(&buf, f.hex) });
        }
    }
};

/// Series `s` holds `s * 100 + ts` at 1, 2, 11 and 12.
fn expectSeries(eng: *engine.Engine, count: usize) !void {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    for (1..count + 1) |s| {
        const it = try eng.queryPoints(arena.allocator(), s, 0, 1000);
        for ([_]i64{ 1, 2, 11, 12 }) |ts| {
            const p = it.next() orelse return error.MissingPoint;
            try testing.expectEqual(ts, p.ts);
            try testing.expectEqual(@as(i64, @intCast(s)) * 100 + ts, p.value);
        }
        try testing.expectEqual(null, it.next());
    }
}

test "encrypted stores of v0.2.27 return every series" {
    for ([_][]const File{ &flushed_store, &compacted_store }) |files| {
        var dir = try Dir.init();
        defer dir.deinit();
        try dir.write(files);
        var pool = try thread_pool.ThreadPool.init(testing.allocator, .{ .max_threads = 1 });
        defer pool.deinit();
        var eng = try engine.Engine.init(testing.allocator, .{ .data_dir = dir.path, .encryption_key = key }, &pool);
        defer eng.deinit();

        try expectSeries(&eng, 3);
        try eng.compactAll();
        try expectSeries(&eng, 3);
    }
}

test "encrypted segments return every one of many series" {
    var dir = try Dir.init();
    defer dir.deinit();
    var pool = try thread_pool.ThreadPool.init(testing.allocator, .{ .max_threads = 1 });
    defer pool.deinit();
    var eng = try engine.Engine.init(testing.allocator, .{ .data_dir = dir.path, .encryption_key = key }, &pool);
    defer eng.deinit();
    for ([_]i64{ 0, 10 }) |base| {
        for (1..41) |s| {
            const v = @as(i64, @intCast(s)) * 100 + base;
            try eng.appendPoints(s, &.{ .{ .ts = base + 1, .value = v + 1 }, .{ .ts = base + 2, .value = v + 2 } });
        }
        try eng.flush();
    }
    try expectSeries(&eng, 40);
    try eng.compactAll();
    try expectSeries(&eng, 40);
}

test "a series with several blocks behind other series" {
    var dir = try Dir.init();
    defer dir.deinit();
    const path = try std.fmt.allocPrint(testing.allocator, "{s}/x.tsseg", .{dir.path});
    defer testing.allocator.free(path);
    const enc: segment.EncryptionContext = .{ .key = key, .graph_uuid = @splat(7), .segment_id = 1 };
    // Series 9 lies before series 2, and series 2 has three blocks.
    const order = [_]types.SeriesId{ 9, 9, 2, 2, 2, 5 };
    {
        var w = try segment.SegmentWriter.initWithEncryption(testing.allocator, path, enc);
        defer w.deinit();
        for (order, 0..) |s, i| try w.writeBlock(s, &.{.{ .ts = @intCast(i), .value = 1 }});
        try w.sync();
    }
    var r = try segment.SegmentReader.initWithEncryption(testing.allocator, path, enc);
    defer r.deinit();
    for ([_]struct { types.SeriesId, u32, u32 }{ .{ 9, 0, 2 }, .{ 2, 2, 3 }, .{ 5, 5, 1 } }) |c| {
        var it = r.seek(r.findSeries(c[0]).?);
        for (0..c[2]) |i| {
            const pts = try (try it.next()).?.decodePoints(testing.allocator);
            defer testing.allocator.free(pts);
            try testing.expectEqual(@as(i64, c[1]) + @as(i64, @intCast(i)), pts[0].ts);
        }
    }
}

test "a segment with interleaved series is scanned in full" {
    for ([_]?segment.EncryptionContext{ null, .{ .key = key, .graph_uuid = @splat(7), .segment_id = 1 } }) |enc| {
        var dir = try Dir.init();
        defer dir.deinit();
        const path = try std.fmt.allocPrint(testing.allocator, "{s}/x.tsseg", .{dir.path});
        defer testing.allocator.free(path);
        {
            var w = try segment.SegmentWriter.initWithEncryption(testing.allocator, path, enc);
            defer w.deinit();
            for ([_]types.SeriesId{ 1, 2, 1 }) |s| try w.writeBlock(s, &.{.{ .ts = 1, .value = 1 }});
            try w.sync();
        }
        var r = try segment.SegmentReader.initWithEncryption(testing.allocator, path, enc);
        defer r.deinit();
        try testing.expect(r.footer == null);
        var it = r.iterator();
        var blocks: usize = 0;
        while (try it.next()) |b| : (blocks += 1) testing.allocator.free(try b.decodePoints(testing.allocator));
        try testing.expectEqual(3, blocks);
    }
}
