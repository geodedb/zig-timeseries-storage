// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros

//! Segments whose footer is missing, partial or damaged, and segments with
//! damaged blocks: what readers and the footer migration make of them
//! (SONNY-8466).

const std = @import("std");
const testing = std.testing;
const migration = @import("migration.zig");
const segment = @import("segment.zig");
const Point = @import("types.zig").Point;

const io = std.Io.Threaded.global_single_threaded.io();
const enc: segment.EncryptionContext = .{ .key = @splat(7), .graph_uuid = @splat(1), .segment_id = 1 };

const File = struct {
    tmp: testing.TmpDir,
    path: []u8,
    /// End of the blocks.
    data_end: u64,
    encryption: ?segment.EncryptionContext,

    /// Series 1 to 3 with a block each.
    fn init(self: *File, encryption: ?segment.EncryptionContext) !void {
        self.tmp = testing.tmpDir(.{});
        errdefer self.tmp.cleanup();
        const dir = try self.tmp.dir.realPathFileAlloc(io, ".", testing.allocator);
        defer testing.allocator.free(dir);
        self.path = try segment.segmentPath(testing.allocator, dir, 1);
        errdefer testing.allocator.free(self.path);
        self.encryption = encryption;
        var w = try segment.SegmentWriter.initWithEncryption(testing.allocator, self.path, encryption);
        defer w.deinit();
        for (1..4) |id| try w.writeBlock(id, &.{ .{ .ts = 1, .value = 10 }, .{ .ts = 2, .value = 20 } });
        self.data_end = w.current_offset;
        try w.sync();
    }

    fn deinit(self: *File) void {
        testing.allocator.free(self.path);
        self.tmp.cleanup();
    }

    fn read(self: *File) ![]u8 {
        return self.tmp.dir.readFileAlloc(io, "1.tsseg", testing.allocator, .unlimited);
    }

    fn write(self: *File, data: []const u8) !void {
        try self.tmp.dir.writeFile(io, .{ .sub_path = "1.tsseg", .data = data });
    }

    /// Every block can be read, and nothing but the blocks.
    fn expectBlocks(self: *File) !void {
        var r = try segment.SegmentReader.initWithEncryption(testing.allocator, self.path, self.encryption);
        defer r.deinit();
        var it = r.iterator();
        var id: u128 = 1;
        while (try it.next()) |block| : (id += 1) {
            try testing.expectEqual(id, block.header.series_id);
            const points = try block.decodePoints(testing.allocator);
            defer testing.allocator.free(points);
            try testing.expectEqualSlices(Point, &.{ .{ .ts = 1, .value = 10 }, .{ .ts = 2, .value = 20 } }, points);
        }
        try testing.expectEqual(4, id);
    }

    fn expectMigrationRefuses(self: *File) !void {
        const before = try self.read();
        defer testing.allocator.free(before);
        try testing.expectError(error.SegmentCorrupted, migration.migrateSegmentFooter(testing.allocator, io, self.path));
        const after = try self.read();
        defer testing.allocator.free(after);
        try testing.expectEqualSlices(u8, before, after);
    }
};

test "footer migration: a segment with a damaged block stays as it is" {
    for ([_]?segment.EncryptionContext{ null, enc }) |encryption| {
        var f: File = undefined;
        try f.init(encryption);
        defer f.deinit();
        const good = try f.read();
        defer testing.allocator.free(good);
        // The data_len of the first block, with and without the footer.
        for ([_]usize{ @intCast(f.data_end), good.len - 1 }) |len| {
            for ([_]u8{ 0x01, 0xff }) |flip| {
                const bad = try testing.allocator.dupe(u8, good[0..len]);
                defer testing.allocator.free(bad);
                bad[segment.SEGMENT_MAGIC.len + 85] ^= flip;
                try f.write(bad);
                try f.expectMigrationRefuses();
            }
        }
    }
}

test "footer migration: unknown bytes after the blocks stay" {
    var f: File = undefined;
    try f.init(null);
    defer f.deinit();
    const good = try f.read();
    defer testing.allocator.free(good);
    const bad = try std.mem.concat(testing.allocator, u8, &.{ good[0..@intCast(f.data_end)], &@as([32]u8, @splat(0xab)) });
    defer testing.allocator.free(bad);
    try f.write(bad);
    try f.expectMigrationRefuses();
    const no_block = try std.mem.concat(testing.allocator, u8, &.{ good[0..segment.SEGMENT_MAGIC.len], "unknown bytes" });
    defer testing.allocator.free(no_block);
    try f.write(no_block);
    try f.expectMigrationRefuses();
}

test "footer: readable and repaired after any partial write" {
    for ([_]?segment.EncryptionContext{ null, enc }) |encryption| {
        var f: File = undefined;
        try f.init(encryption);
        defer f.deinit();
        const good = try f.read();
        defer testing.allocator.free(good);
        const data_end: usize = @intCast(f.data_end);
        for (data_end..good.len) |len| {
            try f.write(good[0..len]);
            try f.expectBlocks();
            _ = try migration.migrateSegmentFooter(testing.allocator, io, f.path);
            const repaired = try f.read();
            defer testing.allocator.free(repaired);
            try testing.expectEqualSlices(u8, good, repaired);
        }
        // Pages of it that never reached the disk.
        for ([_][2]usize{ .{ data_end, good.len }, .{ data_end, good.len - 16 }, .{ good.len - 8, good.len } }) |hole| {
            const bad = try testing.allocator.dupe(u8, good);
            defer testing.allocator.free(bad);
            @memset(bad[hole[0]..hole[1]], 0);
            try f.write(bad);
            try f.expectBlocks();
            _ = try migration.migrateSegmentFooter(testing.allocator, io, f.path);
            const repaired = try f.read();
            defer testing.allocator.free(repaired);
            try testing.expectEqualSlices(u8, good, repaired);
        }
    }
}

test "footer: a damaged one does not hide where the blocks end" {
    for ([_]?segment.EncryptionContext{ null, enc }) |encryption| {
        var f: File = undefined;
        try f.init(encryption);
        defer f.deinit();
        const good = try f.read();
        defer testing.allocator.free(good);
        for (@intCast(f.data_end)..good.len - 16) |i| {
            const bad = try testing.allocator.dupe(u8, good);
            defer testing.allocator.free(bad);
            bad[i] ^= 0x41;
            try f.write(bad);
            try f.expectBlocks();
        }
    }
}

test "migrateSegment: a file onto itself" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try tmp.dir.realPathFileAlloc(io, ".", testing.allocator);
    defer testing.allocator.free(dir);
    const path = try segment.segmentPath(testing.allocator, dir, 1);
    defer testing.allocator.free(path);
    // One block without points or payload.
    var v1: [8 + 88]u8 = @splat(0);
    @memcpy(v1[0..8], &migration.SEGMENT_MAGIC_V1);
    v1[8] = 5;
    try tmp.dir.writeFile(io, .{ .sub_path = "1.tsseg", .data = &v1 });
    try testing.expectEqual(1, try migration.migrateSegment(testing.allocator, path, path));
    const v2 = try tmp.dir.readFileAlloc(io, "1.tsseg", testing.allocator, .unlimited);
    defer testing.allocator.free(v2);
    try testing.expectEqualSlices(u8, &segment.SEGMENT_MAGIC, v2[0..8]);
    try testing.expectEqualSlices(u8, v1[8..], v2[8 .. 8 + 88]);
}
