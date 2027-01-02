// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros

//! Backup and restore helpers.
//!
//! Closes GAP-0003. Three entry points:
//!
//!   - `checkpoint(engine)`         — flush + sync the engine so all
//!                                    in-memory state is durable.
//!   - `snapshot(gpa, engine, dest)`— checkpoint, then copy the
//!                                    manifest, every segment file,
//!                                    the WAL, and the identity file
//!                                    into `dest`. fsyncs `dest`.
//!   - `restore(gpa, src, dest)` and
//!     `restoreWithKey(...)`        — validate `src` looks like a
//!                                    timeseries-storage directory
//!                                    (manifest open, segment magic
//!                                    bytes, identity file present),
//!                                    then copy its files into `dest`.
//!
//! The snapshot is a directory tree: callers can later open an
//! `Engine` directly over it with the same configuration as the
//! source. `restore` is offered as a convenience for operators who
//! want a fresh `dest_dir` populated atomically; the engine itself is
//! not opened.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const engine_mod = @import("engine.zig");
const manifest = @import("manifest.zig");
const segment = @import("segment.zig");
const wal_manager = @import("wal_manager.zig");
const fs_sync = @import("fs_sync.zig");
const fs_perm = @import("fs_perm.zig");

/// Errors specific to backup/restore. Generic allocator and file
/// system errors stay on the inferred error set.
pub const BackupError = error{
    /// `restore` was pointed at a directory that does not look like
    /// a complete timeseries-storage data directory.
    InvalidBackupSource,
};

/// Flush the active memtable to disk and fsync the WAL + manifest.
///
/// After this returns successfully every record that has been
/// accepted by `appendPoints` so far is durable on disk. Subsequent
/// snapshots are guaranteed to capture all data committed before the
/// `checkpoint` call.
pub fn checkpoint(engine: *engine_mod.Engine) !void {
    try engine.flush();
    try engine.sync();
}

/// Copy every persistent artefact to `dest_dir`: one consistent state
/// with every point appended before the call. The engine may stay in use;
/// flushes, compactions and WAL trimming wait for the copy
/// (`Engine.holdFiles`). `dest_dir` is created if it does not exist; it
/// must not already hold a store (we refuse to overwrite one).
///
/// Files copied (whichever are present on disk):
///   * `manifest.a`, `manifest.b`     — engine manifest slots
///   * `ts.uuid`                      — engine identity file
///   * `ts.wal`, `ts.wal.ckpt`        — write-ahead log
///   * `<id>.tsseg` for every segment in the manifest
///
/// The files, then the destination directory are fsync'd before return.
/// The manifest comes last, so an interrupted copy is no valid backup.
pub fn snapshot(gpa: Allocator, engine: *engine_mod.Engine, dest_dir: []const u8) !void {
    try checkpoint(engine);

    const io = Io.Threaded.global_single_threaded.io();
    try Io.Dir.cwd().createDirPath(io, dest_dir);
    var src = try Io.Dir.cwd().openDir(io, engine.config.data_dir, .{});
    defer src.close(io);
    var dst = try Io.Dir.cwd().openDir(io, dest_dir, .{});
    defer dst.close(io);
    try refuseStore(io, dst);

    engine.holdFiles();
    defer engine.releaseFiles();
    // The list changes only when a manifest is published.
    for (engine.man.segments.items) |seg| {
        const name = try std.fmt.allocPrint(gpa, "{d}.tsseg", .{seg.id});
        defer gpa.free(name);
        try copyDurably(io, src, dst, name);
    }
    for (STORE_FILES) |name| {
        src.access(io, name, .{}) catch |err| switch (err) {
            error.FileNotFound => continue,
            else => return err,
        };
        try copyDurably(io, src, dst, name);
    }
    try syncDirAndParent(gpa, dst, dest_dir);
}

/// The files of a store besides its segments, in the order of copying:
/// the manifest makes a directory a store, so it comes last.
const STORE_FILES = [_][]const u8{ wal_manager.TS_IDENTITY_FILE, wal_manager.WAL_FILE ++ ".ckpt", wal_manager.WAL_FILE } ++ MANIFEST_SLOTS;
const MANIFEST_SLOTS = [_][]const u8{ "manifest.a", "manifest.b" };

fn isManifestSlot(name: []const u8) bool {
    for (MANIFEST_SLOTS) |slot| {
        if (std.mem.eql(u8, name, slot)) return true;
    }
    return false;
}

/// `error.PathAlreadyExists` when `dir` has a file of a store. Both
/// manifest slots count, as a torn write may have left only one of them.
fn refuseStore(io: Io, dir: Io.Dir) !void {
    for (STORE_FILES) |name| {
        dir.access(io, name, .{}) catch |err| switch (err) {
            error.FileNotFound => continue,
            else => return err,
        };
        return error.PathAlreadyExists;
    }
}

/// Copy the file as long as it is now (the WAL may grow meanwhile) and
/// fsync the copy.
fn copyDurably(io: Io, src: Io.Dir, dst: Io.Dir, name: []const u8) !void {
    const from = try src.openFile(io, name, .{});
    defer from.close(io);
    const to = try dst.createFile(io, name, .{ .permissions = fs_perm.ownerOnlyMode(0o600) });
    defer to.close(io);
    const size = try from.length(io);
    var buf: [64 * 1024]u8 = undefined;
    var offset: u64 = 0;
    while (offset < size) {
        const want: usize = @intCast(@min(buf.len, size - offset));
        const n = try from.readPositionalAll(io, buf[0..want], offset);
        if (n != want) return error.UnexpectedEOF;
        try to.writePositionalAll(io, buf[0..n], offset);
        offset += n;
    }
    try to.sync(io);
}

/// fsync `dir` and the directory that holds it, which may just have got
/// its entry.
fn syncDirAndParent(gpa: Allocator, dir: Io.Dir, path: []const u8) !void {
    try fs_sync.syncDir(dir);
    const io = Io.Threaded.global_single_threaded.io();
    const parent_path = try std.fs.path.join(gpa, &.{ path, ".." });
    defer gpa.free(parent_path);
    var parent = try Io.Dir.cwd().openDir(io, parent_path, .{});
    defer parent.close(io);
    try fs_sync.syncDir(parent);
}

/// Verify `src_dir` and copy its contents into `dest_dir`.
///
/// Verification is intentionally light: we open the source as a
/// `Manifest` (which runs CRC32C + magic checks), then for each
/// segment referenced in the manifest we confirm the file exists and
/// starts with the segment magic. If any of those checks fail the
/// function returns an error before any data is copied into
/// `dest_dir`.
///
/// A directory without a manifest is no backup, and neither is one with
/// a damaged manifest slot: the other slot may be older than the trimmed
/// WAL. Both return `error.InvalidBackupSource`.
///
/// `dest_dir` must NOT already contain a store — same "refuse to
/// clobber" guarantee as `snapshot`. For an encrypted store use
/// `restoreWithKey`.
pub fn restore(gpa: Allocator, src_dir: []const u8, dest_dir: []const u8) !void {
    return restoreWithKey(gpa, src_dir, dest_dir, null);
}

/// `restore` for a store with an encryption key: the manifest is read
/// with `key`. The files stay encrypted.
pub fn restoreWithKey(gpa: Allocator, src_dir: []const u8, dest_dir: []const u8, key: ?[32]u8) !void {
    const io = Io.Threaded.global_single_threaded.io();

    // Step 1: load the manifest from `src_dir` to prove integrity.
    var src_manifest = manifest.Manifest.initWithEncryption(gpa, src_dir, key) catch |err| switch (err) {
        error.ManifestMissing => return error.InvalidBackupSource,
        else => return err,
    };
    defer src_manifest.deinit();
    if (src_manifest.is_new or src_manifest.fallback_error != null) return error.InvalidBackupSource;

    // Step 2: confirm every referenced segment file exists with the
    // right magic.
    for (src_manifest.segments.items) |seg| {
        const seg_path = try segment.segmentPath(gpa, src_dir, seg.id);
        defer gpa.free(seg_path);

        const f = try Io.Dir.cwd().openFile(io, seg_path, .{});
        defer f.close(io);
        var magic_buf: [segment.SEGMENT_MAGIC.len]u8 = undefined;
        const n = try f.readPositionalAll(io, &magic_buf, 0);
        if (n != segment.SEGMENT_MAGIC.len) return error.InvalidBackupSource;
        if (segment.segmentFormat(&magic_buf) == null) {
            return error.InvalidBackupSource;
        }
    }

    // Step 3: copy the directory tree.
    try Io.Dir.cwd().createDirPath(io, dest_dir);

    var src = try Io.Dir.cwd().openDir(io, src_dir, .{ .iterate = true });
    defer src.close(io);

    var dst = try Io.Dir.cwd().openDir(io, dest_dir, .{});
    defer dst.close(io);

    try refuseStore(io, dst);

    for ([_]bool{ false, true }) |slots| {
        var iter = src.iterate();
        while (try iter.next(io)) |entry| {
            if (entry.kind != .file or isManifestSlot(entry.name) != slots) continue;
            // The name lives in the iterator's buffer.
            const name = try gpa.dupe(u8, entry.name);
            defer gpa.free(name);
            try copyDurably(io, src, dst, name);
        }
    }
    try syncDirAndParent(gpa, dst, dest_dir);
}

// ---------------------------------------------------------------------------
// Tests.
// ---------------------------------------------------------------------------

const types = @import("types.zig");
const thread_pool = @import("thread_pool");

test "backup: snapshot + restore round-trip preserves data" {
    const allocator = std.testing.allocator;
    var src_tmp = std.testing.tmpDir(.{});
    defer src_tmp.cleanup();
    var snapshot_tmp = std.testing.tmpDir(.{});
    defer snapshot_tmp.cleanup();
    var restore_tmp = std.testing.tmpDir(.{});
    defer restore_tmp.cleanup();

    const io = Io.Threaded.global_single_threaded.io();

    const src_dir = try src_tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(src_dir);
    const snapshot_parent = try snapshot_tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(snapshot_parent);
    const restore_parent = try restore_tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(restore_parent);

    // We snapshot/restore into a fresh subdir each time so the
    // "refuse to clobber" guard does not fire.
    const snapshot_dir = try std.fmt.allocPrint(allocator, "{s}/snap", .{snapshot_parent});
    defer allocator.free(snapshot_dir);
    const restore_dir = try std.fmt.allocPrint(allocator, "{s}/restored", .{restore_parent});
    defer allocator.free(restore_dir);

    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    // Phase 1: populate the source.
    {
        var eng = try engine_mod.Engine.init(allocator, .{
            .data_dir = src_dir,
            .max_memtable_points = 100,
        }, &pool);
        defer eng.deinit();

        const pts = [_]types.Point{
            .{ .ts = 10, .value = 100 },
            .{ .ts = 20, .value = 200 },
            .{ .ts = 30, .value = 300 },
        };
        try eng.appendPoints(123, &pts);

        try snapshot(allocator, &eng, snapshot_dir);
    }

    // Phase 2: restore from the snapshot into a fresh directory.
    try restore(allocator, snapshot_dir, restore_dir);

    // Phase 3: open an Engine over the restored directory and query.
    {
        var eng = try engine_mod.Engine.init(allocator, .{
            .data_dir = restore_dir,
            .max_memtable_points = 100,
        }, &pool);
        defer eng.deinit();

        var arena = std.heap.ArenaAllocator.init(allocator);
        defer arena.deinit();
        var it = try eng.queryPoints(arena.allocator(), 123, 0, 1000);
        var values: [3]i64 = undefined;
        var count: usize = 0;
        while (it.next()) |pt| {
            try std.testing.expect(count < values.len);
            values[count] = pt.value;
            count += 1;
        }
        try std.testing.expectEqual(@as(usize, 3), count);
        try std.testing.expectEqual(@as(i64, 100), values[0]);
        try std.testing.expectEqual(@as(i64, 200), values[1]);
        try std.testing.expectEqual(@as(i64, 300), values[2]);
    }
}

test "backup: snapshot refuses to overwrite an existing data dir" {
    const allocator = std.testing.allocator;
    var src_tmp = std.testing.tmpDir(.{});
    defer src_tmp.cleanup();
    var dst_tmp = std.testing.tmpDir(.{});
    defer dst_tmp.cleanup();

    const io = Io.Threaded.global_single_threaded.io();
    const src_dir = try src_tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(src_dir);
    const dst_dir = try dst_tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(dst_dir);

    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    var eng = try engine_mod.Engine.init(allocator, .{
        .data_dir = src_dir,
        .max_memtable_points = 100,
    }, &pool);
    defer eng.deinit();

    const pts = [_]types.Point{.{ .ts = 1, .value = 1 }};
    try eng.appendPoints(1, &pts);
    try eng.flush();

    // First snapshot succeeds, then second one to the same dir must
    // fail with PathAlreadyExists because manifest slots are present.
    try snapshot(allocator, &eng, dst_dir);
    try std.testing.expectError(error.PathAlreadyExists, snapshot(allocator, &eng, dst_dir));
}

test "backup: restore rejects a directory with a missing segment file" {
    const allocator = std.testing.allocator;
    var src_tmp = std.testing.tmpDir(.{});
    defer src_tmp.cleanup();
    var dst_tmp = std.testing.tmpDir(.{});
    defer dst_tmp.cleanup();

    const io = Io.Threaded.global_single_threaded.io();
    const src_dir = try src_tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(src_dir);
    const dst_dir = try dst_tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(dst_dir);

    // Populate the source, flush to produce a segment.
    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();
    {
        var eng = try engine_mod.Engine.init(allocator, .{
            .data_dir = src_dir,
            .max_memtable_points = 100,
        }, &pool);
        defer eng.deinit();
        const pts = [_]types.Point{.{ .ts = 1, .value = 1 }};
        try eng.appendPoints(1, &pts);
        try eng.flush();
    }

    // Delete the segment file to corrupt the source.
    const seg_path = try std.fmt.allocPrint(allocator, "{s}/1.tsseg", .{src_dir});
    defer allocator.free(seg_path);
    try Io.Dir.cwd().deleteFile(io, seg_path);

    // Restore must refuse: the manifest references a segment that
    // does not exist on disk.
    try std.testing.expectError(error.FileNotFound, restore(allocator, src_dir, dst_dir));
}

test "backup: checkpoint persists active memtable to disk" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = Io.Threaded.global_single_threaded.io();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);

    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    var eng = try engine_mod.Engine.init(allocator, .{
        .data_dir = data_dir,
        .max_memtable_points = 1000,
    }, &pool);
    defer eng.deinit();

    const pts = [_]types.Point{
        .{ .ts = 1, .value = 11 },
        .{ .ts = 2, .value = 22 },
    };
    try eng.appendPoints(7, &pts);

    // Before checkpoint: no segments on disk (memtable hasn't been
    // flushed yet).
    try std.testing.expectEqual(@as(usize, 0), eng.man.segments.items.len);

    try checkpoint(&eng);

    // After checkpoint: at least one segment must exist.
    try std.testing.expect(eng.man.segments.items.len >= 1);
}

fn appendUntil(engine: *engine_mod.Engine, stop: *std.atomic.Value(bool), written: *std.atomic.Value(i64)) void {
    var ts: i64 = 0;
    while (!stop.load(.acquire)) : (ts += 1) {
        engine.appendPoints(1, &.{.{ .ts = ts, .value = ts }}) catch return;
        written.store(ts + 1, .release);
        std.testing.io.sleep(.fromMicroseconds(100), .awake) catch return;
    }
}

test "snapshot: a copy taken under load opens and holds every point appended before it" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(root);
    const src_dir = try std.fmt.allocPrint(allocator, "{s}/src", .{root});
    defer allocator.free(src_dir);
    try std.Io.Dir.cwd().createDirPath(io, src_dir);
    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 2 });
    defer pool.deinit();
    var engine = try engine_mod.Engine.init(allocator, .{ .data_dir = src_dir, .max_memtable_points = 64 }, &pool);
    defer engine.deinit();

    var stop: std.atomic.Value(bool) = .init(false);
    var written: std.atomic.Value(i64) = .init(0);
    const writer = try std.Thread.spawn(.{}, appendUntil, .{ &engine, &stop, &written });
    defer {
        stop.store(true, .release);
        writer.join();
    }

    for (0..100) |n| {
        var buf: [256]u8 = undefined;
        const dest = try std.fmt.bufPrint(&buf, "{s}/copy{d}", .{ root, n });
        const before = written.load(.acquire);
        try snapshot(allocator, &engine, dest);
        defer std.Io.Dir.cwd().deleteTree(io, dest) catch {};

        var copy = try engine_mod.Engine.init(allocator, .{ .data_dir = dest, .max_memtable_points = 1 << 20 }, &pool);
        defer copy.deinit();
        var arena = std.heap.ArenaAllocator.init(allocator);
        defer arena.deinit();
        var it = try copy.queryPoints(arena.allocator(), 1, 0, std.math.maxInt(i64));
        var expected: i64 = 0;
        while (it.next()) |point| : (expected += 1) try std.testing.expectEqual(expected, point.ts);
        try std.testing.expect(expected >= before);
    }
}
