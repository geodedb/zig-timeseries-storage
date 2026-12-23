// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros

const std = @import("std");
const Allocator = std.mem.Allocator;
const types = @import("types.zig");
const segment = @import("segment.zig");
const iterator = @import("iterator.zig");
const thread_pool = @import("thread_pool");
const safety = @import("safety.zig");

const BlockInfo = struct {
    file_index: usize,
    block: segment.Block,
};

/// Per-series streaming iterator (P-MEM-001 / P-MEM-005).
///
/// Holds a list of `Block`s that share the same `series_id`,
/// decoded ONE AT A TIME on demand. The previous implementation
/// decoded every block in the list up front, accumulating the
/// entire per-series point sequence in RAM before writing a single
/// output block — peak memory was O(total-points-across-all-input-segments)
/// per series, which blew up for large compactions.
///
/// `BlockStreamIterator` decodes block N+1 only after block N is
/// exhausted, freeing the points slice from the previous block
/// before allocating the next. Peak memory per series is now
/// O(largest-input-block).
const BlockStreamIterator = struct {
    pub const MAGIC: u32 = safety.Magic.block_stream_iterator;
    magic: u32 = MAGIC,
    allocator: Allocator,
    blocks: []const BlockInfo,
    block_idx: usize = 0,
    current_points: []types.Point = &[_]types.Point{},
    pos: usize = 0,
    /// Why the stream ended early, and on which input. `PointIterator`
    /// cannot carry it, so the merge looks here when it is done.
    failed: ?anyerror = null,
    failed_input: usize = 0,
    /// The failure is a block that does not read back as its header records.
    mismatch: bool = false,
    mismatch_offset: u64 = 0,

    fn next(self: *BlockStreamIterator) ?types.Point {
        while (true) {
            if (self.pos < self.current_points.len) {
                const pt = self.current_points[self.pos];
                self.pos += 1;
                return pt;
            }

            // Current block exhausted; free it and advance.
            if (self.current_points.len > 0) {
                self.allocator.free(self.current_points);
                self.current_points = &[_]types.Point{};
                self.pos = 0;
            }

            if (self.block_idx >= self.blocks.len) return null;

            const blk = self.blocks[self.block_idx];
            self.block_idx += 1;
            self.current_points = blk.block.decodePoints(self.allocator) catch |err| {
                self.failed = err;
                self.failed_input = blk.file_index;
                return null;
            };
            if (!matchesHeader(self.current_points, blk.block.header.stats)) {
                self.mismatch = true;
                self.mismatch_offset = blk.block.header_offset;
                self.failed = error.BlockCorrupted;
                self.failed_input = blk.file_index;
                return null;
            }
            self.pos = 0;
        }
    }

    /// False for a block written with a truncated gap, whose header is what
    /// can still repair it: it must not be rewritten.
    fn matchesHeader(points: []const types.Point, stats: anytype) bool {
        var lowest: i64 = std.math.maxInt(i64);
        var highest: i64 = std.math.minInt(i64);
        for (points) |p| {
            lowest = @min(lowest, p.ts);
            highest = @max(highest, p.ts);
        }
        return points.len == stats.count and lowest == stats.min_ts and highest == stats.max_ts;
    }

    fn deinit(self: *BlockStreamIterator) void {
        if (self.current_points.len > 0) {
            self.allocator.free(self.current_points);
            self.current_points = &[_]types.Point{};
            self.pos = 0;
        }
    }

    fn pointIterator(self: *BlockStreamIterator) iterator.PointIterator {
        return .{
            .ptr = self,
            .nextFn = struct {
                fn next(ptr: *anyopaque) ?types.Point {
                    const typed = safety.castCtx(BlockStreamIterator, ptr);
                    return typed.next();
                }
            }.next,
        };
    }
};

/// Target size of the per-series output buffer in points. Picked to
/// match typical L0 flush block sizes — small enough that peak RAM
/// stays bounded, large enough that Gorilla compression is effective
/// (per-block fixed header overhead amortised over a few hundred
/// points). Adjustable via `Compactor.config.target_block_points`.
const DEFAULT_TARGET_BLOCK_POINTS: usize = 256;

/// Per-input/per-output encryption descriptor for the compactor.
/// Used so encrypted inputs can be decrypted while reading and the
/// output can be re-encrypted under the same key. Closes GAP-0001.
pub const CompactionEncryption = struct {
    /// Encryption contexts for the input segments, in the same order
    /// as `input_paths`. `null` entries mean the corresponding input
    /// is plaintext.
    inputs: []const ?segment.EncryptionContext,
    /// Encryption context for the output segment. `null` writes a
    /// plaintext output.
    output: ?segment.EncryptionContext,
};

/// Merge engine for combining multiple segments into a single segment.
///
/// `compactSegments` takes a list of input segment paths and an output
/// segment path. For each `SeriesId` present in any input segment, it
/// streams the per-series blocks through a `MergeIterator`, dedupes
/// same-timestamp entries (later iterator wins; see `MergeIterator`'s
/// doc-comment for the precise tie-breaker), accumulates into a
/// block-sized buffer, and emits an output block when the buffer
/// fills (or the input is exhausted for that series).
///
/// The compactor does not delete the input segments — that is the
/// engine's responsibility once the manifest has been updated to point
/// at the new output segment. The compactor borrows the supplied
/// thread pool for any future parallel-merge work; today the merge is
/// single-threaded but the dependency is kept so callers do not have
/// to plumb a new pool through later.
pub const Compactor = struct {
    allocator: Allocator,
    pool: *thread_pool.ThreadPool,
    target_block_points: usize = DEFAULT_TARGET_BLOCK_POINTS,
    /// The input that made the last merge fail, when damage did.
    damaged: ?Damage = null,
    /// The input that could not be read, when that was not damage.
    unreadable: ?usize = null,
    /// The manifest's point count for each input, in order; 0 or absent when
    /// unknown.
    input_points: []const u64 = &.{},

    pub const Damage = struct {
        /// Index into `input_paths`.
        input: usize,
        /// Null when the fault is outside any one series.
        series_id: ?types.SeriesId,
        /// The block decodes, but not to what its header records, as an
        /// older version left a block with a long gap.
        mismatch: bool = false,
        offset: u64 = 0,
    };

    /// Whether `err`, met while reading an input, means that the same input
    /// will fail again. Only failures of the machine are named; anything else
    /// is damage, so that an unforeseen error is not retried without end with
    /// every other segment held up behind it. Being wrong that way round only
    /// leaves one segment unmerged until the engine is opened again.
    pub fn isDamage(err: anyerror) bool {
        return switch (err) {
            error.OutOfMemory,
            error.SystemResources,
            error.NoSpaceLeft,
            error.DiskQuota,
            error.ProcessFdQuotaExceeded,
            error.SystemFdQuotaExceeded,
            error.InputOutput,
            error.AccessDenied,
            error.PermissionDenied,
            error.DeviceBusy,
            error.FileBusy,
            error.WouldBlock,
            error.Canceled,
            => false,
            else => true,
        };
    }

    /// Record which input `err` is about. Shortages of memory, space or
    /// descriptors are about none.
    fn blame(self: *Compactor, input: usize, series_id: ?types.SeriesId, err: anyerror) void {
        if (isDamage(err)) {
            self.damaged = .{ .input = input, .series_id = series_id };
        } else switch (err) {
            error.InputOutput,
            error.AccessDenied,
            error.PermissionDenied,
            error.DeviceBusy,
            error.FileBusy,
            error.WouldBlock,
            => self.unreadable = input,
            else => {},
        }
    }

    pub fn init(allocator: Allocator, pool: *thread_pool.ThreadPool) Compactor {
        return .{
            .allocator = allocator,
            .pool = pool,
        };
    }

    /// Backwards-compatible entry point: opens every input as
    /// plaintext and writes the output as plaintext. Returns the
    /// total number of points written to the output segment.
    pub fn compactSegments(self: *Compactor, input_paths: []const []const u8, output_path: []const u8) !u64 {
        return self.compactSegmentsWithEncryption(input_paths, output_path, null);
    }

    /// Streaming compactor (P-MEM-001 / P-MEM-005) with optional
    /// per-segment encryption (GAP-0001).
    ///
    /// Peak RAM is O(target_block_points + largest-input-block) per
    /// series at a time, NOT O(all-points-in-all-input-segments).
    ///
    /// Returns the total number of points written to the output
    /// segment — the caller (engine.runMergeAndCommit) feeds this
    /// into the new segment's manifest `point_count` (graph-storage
    /// af37079 parity: never leave a segment's count unknown when
    /// the writer already knows it exactly).
    pub fn compactSegmentsWithEncryption(
        self: *Compactor,
        input_paths: []const []const u8,
        output_path: []const u8,
        encryption: ?CompactionEncryption,
    ) !u64 {
        var readers = std.ArrayList(segment.SegmentReader).empty;
        defer {
            for (readers.items) |*r| r.deinit();
            readers.deinit(self.allocator);
        }

        for (input_paths, 0..) |path, i| {
            const in_enc: ?segment.EncryptionContext = if (encryption) |e| e.inputs[i] else null;
            const reader = segment.SegmentReader.initWithEncryption(self.allocator, path, in_enc) catch |err| {
                self.blame(i, null, err);
                return err;
            };
            try readers.append(self.allocator, reader);
            const points = if (i < self.input_points.len) self.input_points[i] else 0;
            readers.items[i].verify(self.allocator, points) catch |err| {
                self.blame(i, null, err);
                return err;
            };
        }

        // Map SeriesId -> list of BlockInfo. Each entry retains its
        // input segment index for the stable tie-break documented on
        // MergeIterator (earliest-added wins).
        var series_blocks = std.AutoHashMap(types.SeriesId, std.ArrayList(BlockInfo)).init(self.allocator);
        defer {
            var it = series_blocks.valueIterator();
            while (it.next()) |list| {
                list.deinit(self.allocator);
            }
            series_blocks.deinit();
        }

        for (readers.items, 0..) |*r, i| {
            var block_it = r.iterator();
            while (block_it.next() catch |err| {
                self.blame(i, null, err);
                return err;
            }) |blk| {
                const gop = try series_blocks.getOrPut(blk.header.series_id);
                if (!gop.found_existing) {
                    gop.value_ptr.* = std.ArrayList(BlockInfo).empty;
                }
                try gop.value_ptr.append(self.allocator, .{ .file_index = i, .block = blk });
            }
        }

        const out_enc: ?segment.EncryptionContext = if (encryption) |e| e.output else null;
        var writer = try segment.SegmentWriter.initWithEncryption(self.allocator, output_path, out_enc);
        defer writer.deinit();

        var total_points: u64 = 0;
        var it = series_blocks.iterator();
        while (it.next()) |entry| {
            total_points += try self.compactOneSeries(&writer, entry.key_ptr.*, entry.value_ptr.items);
        }

        // Durability ordering: the merged segment MUST be fsynced
        // before the engine updates the manifest to reference it.
        try writer.sync();

        return total_points;
    }

    /// Stream-compact one series. Allocates one `BlockStreamIterator`
    /// per input segment that has any block for `series_id`, wires
    /// them into a `MergeIterator`, and emits output blocks of at
    /// most `target_block_points` points each.
    fn compactOneSeries(
        self: *Compactor,
        writer: *segment.SegmentWriter,
        series_id: types.SeriesId,
        blocks: []const BlockInfo,
    ) !u64 {
        var written: u64 = 0;
        if (blocks.len == 0) return 0;

        // Partition blocks by file_index to preserve per-stream ordering.
        // The MergeIterator tie-break is "earliest-added iterator wins",
        // so we add streams in file_index order — matching the previous
        // (non-streaming) compactor's emission order for ties.
        var per_file = std.AutoHashMap(usize, std.ArrayList(BlockInfo)).init(self.allocator);
        defer {
            var pf_it = per_file.valueIterator();
            while (pf_it.next()) |list| list.deinit(self.allocator);
            per_file.deinit();
        }
        for (blocks) |binfo| {
            const gop = try per_file.getOrPut(binfo.file_index);
            if (!gop.found_existing) gop.value_ptr.* = std.ArrayList(BlockInfo).empty;
            try gop.value_ptr.append(self.allocator, binfo);
        }

        // Build one BlockStreamIterator per input segment.
        var stream_iters = std.ArrayList(*BlockStreamIterator).empty;
        defer {
            for (stream_iters.items) |si| {
                si.deinit();
                self.allocator.destroy(si);
            }
            stream_iters.deinit(self.allocator);
        }

        var max_file_idx: usize = 0;
        var pf_it = per_file.keyIterator();
        while (pf_it.next()) |k| {
            if (k.* > max_file_idx) max_file_idx = k.*;
        }

        // Walk per_file in ascending file_index order so MergeIterator
        // ties favour the earlier segment, matching the legacy contract.
        var file_idx: usize = 0;
        while (file_idx <= max_file_idx) : (file_idx += 1) {
            const list = per_file.get(file_idx) orelse continue;
            const si = try self.allocator.create(BlockStreamIterator);
            si.* = .{
                .allocator = self.allocator,
                .blocks = list.items,
            };
            try stream_iters.append(self.allocator, si);
        }

        // ENT-001: K is known up-front here — one input stream per
        // partitioned segment in `stream_iters`. Pre-sizing both the
        // iters list and the heap drops `addIterator` allocator
        // pressure from O(log K) doubling reallocs to O(1) reserved
        // capacity. For the L0 default (K=4) the difference is
        // marginal; for broader fan-in (K up to ~64) it matters.
        var merger = try iterator.MergeIterator.initCapacity(
            self.allocator,
            @intCast(stream_iters.items.len),
        );
        defer merger.deinit();
        for (stream_iters.items) |si| {
            try merger.addIterator(si.pointIterator());
        }

        // Output buffer sized to the target block size. Resets after
        // each emit so total peak RAM per series is bounded.
        var out_buf = std.ArrayListUnmanaged(types.Point).empty;
        defer out_buf.deinit(self.allocator);
        try out_buf.ensureTotalCapacity(self.allocator, self.target_block_points);

        while (merger.next()) |pt| {
            // Dedup: same-timestamp entries collapse to the latest
            // arrival. MergeIterator's ordering puts the highest-
            // value (or earliest-added on full ties) last, so
            // overwrite-on-tie matches the previous semantics.
            if (out_buf.items.len > 0 and out_buf.items[out_buf.items.len - 1].ts == pt.ts) {
                out_buf.items[out_buf.items.len - 1] = pt;
            } else {
                try out_buf.append(self.allocator, pt);
            }

            if (out_buf.items.len >= self.target_block_points) {
                try writer.writeBlock(series_id, out_buf.items);
                written += out_buf.items.len;
                out_buf.clearRetainingCapacity();
            }
        }

        for (stream_iters.items) |si| {
            const err = si.failed orelse continue;
            self.blame(si.failed_input, series_id, err);
            if (self.damaged) |*d| {
                d.mismatch = si.mismatch;
                d.offset = si.mismatch_offset;
            }
            return err;
        }

        // Flush the tail.
        if (out_buf.items.len > 0) {
            try writer.writeBlock(series_id, out_buf.items);
            written += out_buf.items.len;
        }

        return written;
    }
};

test "Compactor basic merge" {
    const allocator = std.testing.allocator;
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();

    const path = try tmp_dir.dir.realPathFileAlloc(std.Io.Threaded.global_single_threaded.io(), ".", allocator);
    defer allocator.free(path);

    const seg1_path = try std.fmt.allocPrint(allocator, "{s}/1.tsseg", .{path});
    defer allocator.free(seg1_path);
    const seg2_path = try std.fmt.allocPrint(allocator, "{s}/2.tsseg", .{path});
    defer allocator.free(seg2_path);
    const out_path = try std.fmt.allocPrint(allocator, "{s}/out.tsseg", .{path});
    defer allocator.free(out_path);

    {
        var w1 = try segment.SegmentWriter.init(allocator, seg1_path);
        defer w1.deinit();
        try w1.writeBlock(10, &.{ .{ .ts = 1, .value = 10 }, .{ .ts = 5, .value = 50 } });
        try w1.writeBlock(20, &.{.{ .ts = 2, .value = 20 }});
    }

    {
        var w2 = try segment.SegmentWriter.init(allocator, seg2_path);
        defer w2.deinit();
        try w2.writeBlock(10, &.{.{ .ts = 3, .value = 30 }});
        try w2.writeBlock(30, &.{.{ .ts = 4, .value = 40 }});
    }

    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    var compactor = Compactor.init(allocator, &pool);
    // series 10: 2 (w1) + 1 (w2) = 3; series 20: 1; series 30: 1.
    const out_points = try compactor.compactSegments(&.{ seg1_path, seg2_path }, out_path);
    try std.testing.expectEqual(@as(u64, 5), out_points);

    var r = try segment.SegmentReader.init(allocator, out_path);
    defer r.deinit();

    // Group blocks by series — the streaming compactor may emit
    // multiple smaller blocks for the same series if the input
    // crossed the target_block_points threshold. Correctness is the
    // multiset of (series, ts, value) tuples, not the block count.
    var series10_points = std.ArrayList(types.Point).empty;
    defer series10_points.deinit(allocator);

    var series_seen = std.AutoHashMap(types.SeriesId, void).init(allocator);
    defer series_seen.deinit();

    var it = r.iterator();
    while (try it.next()) |blk| {
        try series_seen.put(blk.header.series_id, {});
        const pts = try blk.decodePoints(allocator);
        defer allocator.free(pts);
        if (blk.header.series_id == 10) {
            try series10_points.appendSlice(allocator, pts);
        }
    }

    // All three series present.
    try std.testing.expect(series_seen.contains(10));
    try std.testing.expect(series_seen.contains(20));
    try std.testing.expect(series_seen.contains(30));

    // Series 10 round-trip: ts must be {1, 3, 5} in ascending order.
    try std.testing.expectEqual(@as(usize, 3), series10_points.items.len);
    try std.testing.expectEqual(@as(i64, 1), series10_points.items[0].ts);
    try std.testing.expectEqual(@as(i64, 3), series10_points.items[1].ts);
    try std.testing.expectEqual(@as(i64, 5), series10_points.items[2].ts);
}

test "Compactor: streaming respects target_block_points (P-MEM-001/P-MEM-005)" {
    const allocator = std.testing.allocator;
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();

    const io = std.Io.Threaded.global_single_threaded.io();
    const path = try tmp_dir.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(path);

    const seg_path = try std.fmt.allocPrint(allocator, "{s}/in.tsseg", .{path});
    defer allocator.free(seg_path);
    const out_path = try std.fmt.allocPrint(allocator, "{s}/out.tsseg", .{path});
    defer allocator.free(out_path);

    // Write a single big block (1000 points) for series 1.
    var pts: [1000]types.Point = undefined;
    for (&pts, 0..) |*p, i| p.* = .{ .ts = @intCast(i + 1), .value = @intCast(i) };
    {
        var w = try segment.SegmentWriter.init(allocator, seg_path);
        defer w.deinit();
        try w.writeBlock(1, &pts);
    }

    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    // target_block_points = 100 — the streaming output must split
    // into 10 blocks of 100 each.
    var compactor = Compactor.init(allocator, &pool);
    compactor.target_block_points = 100;
    const out_points = try compactor.compactSegments(&.{seg_path}, out_path);
    try std.testing.expectEqual(@as(u64, 1000), out_points);

    var r = try segment.SegmentReader.init(allocator, out_path);
    defer r.deinit();

    var block_count: usize = 0;
    var total_points: usize = 0;
    var it = r.iterator();
    while (try it.next()) |blk| {
        block_count += 1;
        const decoded = try blk.decodePoints(allocator);
        defer allocator.free(decoded);
        try std.testing.expect(decoded.len <= 100);
        total_points += decoded.len;
    }

    try std.testing.expectEqual(@as(usize, 10), block_count);
    try std.testing.expectEqual(@as(usize, 1000), total_points);
}

test "Compactor: dedup collapses same-timestamp entries" {
    const allocator = std.testing.allocator;
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();

    const io = std.Io.Threaded.global_single_threaded.io();
    const path = try tmp_dir.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(path);

    const seg1_path = try std.fmt.allocPrint(allocator, "{s}/1.tsseg", .{path});
    defer allocator.free(seg1_path);
    const seg2_path = try std.fmt.allocPrint(allocator, "{s}/2.tsseg", .{path});
    defer allocator.free(seg2_path);
    const out_path = try std.fmt.allocPrint(allocator, "{s}/out.tsseg", .{path});
    defer allocator.free(out_path);

    // Two inputs each writing a point at ts=100 for series 1.
    {
        var w = try segment.SegmentWriter.init(allocator, seg1_path);
        defer w.deinit();
        try w.writeBlock(1, &.{.{ .ts = 100, .value = 10 }});
    }
    {
        var w = try segment.SegmentWriter.init(allocator, seg2_path);
        defer w.deinit();
        try w.writeBlock(1, &.{.{ .ts = 100, .value = 20 }});
    }

    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    var compactor = Compactor.init(allocator, &pool);
    const out_points = try compactor.compactSegments(&.{ seg1_path, seg2_path }, out_path);
    // Two same-ts inputs must collapse to one output point.
    try std.testing.expectEqual(@as(u64, 1), out_points);

    var r = try segment.SegmentReader.init(allocator, out_path);
    defer r.deinit();

    var total_points: usize = 0;
    var it = r.iterator();
    while (try it.next()) |blk| {
        const decoded = try blk.decodePoints(allocator);
        defer allocator.free(decoded);
        total_points += decoded.len;
    }
    // Two same-ts inputs must collapse to one output point.
    try std.testing.expectEqual(@as(usize, 1), total_points);
}

fn damageBlock(path: []const u8, series_id: types.SeriesId, nth: usize) !void {
    var reader = try segment.SegmentReader.init(std.testing.allocator, path);
    defer reader.deinit();
    var it = reader.iterator();
    var seen: usize = 0;
    const offset = while (try it.next()) |blk| {
        if (blk.header.series_id != series_id) continue;
        if (seen == nth) break blk.data_offset;
        seen += 1;
    } else return error.NoSuchBlock;
    const io = std.testing.io;
    const file = try std.Io.Dir.cwd().openFile(io, path, .{ .mode = .read_write });
    defer file.close(io);
    var byte: [1]u8 = undefined;
    _ = try file.readPositionalAll(io, &byte, offset);
    byte[0] ^= 0xff;
    try file.writePositionalAll(io, &byte, offset);
}

test "Compactor: a damaged block fails the merge and names the series and input" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [2][128]u8 = undefined;
    const in = try std.fmt.bufPrint(&buf[0], ".zig-cache/tmp/{s}/1.tsseg", .{&tmp.sub_path});
    const out = try std.fmt.bufPrint(&buf[1], ".zig-cache/tmp/{s}/2.tsseg", .{&tmp.sub_path});
    {
        var w = try segment.SegmentWriter.init(a, in);
        defer w.deinit();
        try w.writeBlock(10, &.{ .{ .ts = 1, .value = 1 }, .{ .ts = 2, .value = 2 } });
        try w.writeBlock(10, &.{ .{ .ts = 3, .value = 3 }, .{ .ts = 4, .value = 4 } });
        try w.writeBlock(10, &.{ .{ .ts = 5, .value = 5 }, .{ .ts = 6, .value = 6 } });
        try w.writeBlock(20, &.{.{ .ts = 1, .value = 1 }});
    }
    try damageBlock(in, 10, 1);

    var pool = try thread_pool.ThreadPool.init(a, .{ .max_threads = 1 });
    defer pool.deinit();
    var compactor = Compactor.init(a, &pool);
    try std.testing.expectError(error.BlockCorrupted, compactor.compactSegments(&.{in}, out));
    try std.testing.expectEqual(@as(?types.SeriesId, 10), compactor.damaged.?.series_id);
    try std.testing.expectEqual(@as(usize, 0), compactor.damaged.?.input);
}

test "Compactor: only failures of the machine are not damage" {
    for ([_]anyerror{ error.OutOfMemory, error.NoSpaceLeft, error.ProcessFdQuotaExceeded, error.InputOutput, error.Canceled }) |err| {
        try std.testing.expect(!Compactor.isDamage(err));
    }
    for ([_]anyerror{ error.BlockCorrupted, error.DecryptionFailed, error.EndOfStream, error.NotYetThoughtOf }) |err| {
        try std.testing.expect(Compactor.isDamage(err));
    }
}

// A block whose points disagree with its header was written with a truncated
// gap. The header is what repairs it, so it must not be rewritten.
test "Compactor: a block that decodes past its header is kept, not rewritten" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [2][128]u8 = undefined;
    const in = try std.fmt.bufPrint(&buf[0], ".zig-cache/tmp/{s}/1.tsseg", .{&tmp.sub_path});
    const out = try std.fmt.bufPrint(&buf[1], ".zig-cache/tmp/{s}/2.tsseg", .{&tmp.sub_path});
    const enc: segment.EncryptionContext = .{ .key = [_]u8{7} ** 32, .graph_uuid = [_]u8{5} ** 16, .segment_id = 1 };
    {
        var w = try segment.SegmentWriter.initWithEncryption(a, in, enc);
        defer w.deinit();
        try w.writeBlock(10, &.{ .{ .ts = 1000, .value = 1 }, .{ .ts = 2000, .value = 2 } });
        try w.sync();
    }
    {
        // max_ts, which the tag does not cover.
        const file = try std.Io.Dir.cwd().openFile(std.testing.io, in, .{ .mode = .read_write });
        defer file.close(std.testing.io);
        try file.writePositionalAll(std.testing.io, &std.mem.toBytes(std.mem.nativeToLittle(i64, 1 << 40)), 8 + 24);
    }
    var pool = try thread_pool.ThreadPool.init(a, .{ .max_threads = 1 });
    defer pool.deinit();
    var compactor = Compactor.init(a, &pool);
    try std.testing.expectError(error.BlockCorrupted, compactor.compactSegmentsWithEncryption(&.{in}, out, .{ .inputs = &.{enc}, .output = enc }));
}
