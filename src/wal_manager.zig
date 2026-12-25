// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros

const std = @import("std");
const Allocator = std.mem.Allocator;
const wal_lib = @import("wal");
const wal_record = @import("wal_record.zig");
const fs_perm = @import("fs_perm.zig");
const fs_sync = @import("fs_sync.zig");
const WalRecord = wal_record.WalRecord;
pub const TS_IDENTITY_FILE = "ts.uuid";
pub const WAL_FILE = "ts.wal";

/// Errors specific to WAL recovery and integrity checks. Module
/// functions that can ALSO fail with allocator or file-system errors
/// keep an inferred error set (`!T`) so they pick up the underlying
/// errors automatically. This set is used for tests and for callers
/// that need to discriminate WAL-specific failures from generic IO.
pub const WalError = error{
    /// `WalRecord.deserialize` could not parse a record (length
    /// mismatch, invalid enum tag, etc.).
    InvalidFormat,
    /// CRC32C mismatch between stored and computed inner checksums
    /// during strict recovery.
    ChecksumMismatch,
    /// The WAL identity file (`ts.uuid`) on disk does not match the
    /// engine's expected UUID.
    UuidMismatch,
    /// A record's payload length exceeded `MAX_WAL_PAYLOAD`.
    WalRecordTooLarge,
} || wal_lib.RecoveryError;

/// Configuration for the WAL manager.
pub const WalConfig = struct {
    encryption_key: ?[32]u8 = null,
    create_identity_if_missing: bool = true,
    /// Accept a corrupt record that valid records follow as the end of
    /// the log instead of failing with `WalCorrupted`. The engine sets
    /// this for `wal_recovery = .salvage`. Key-mode mismatches and wrong
    /// keys always fail, whatever this is set to.
    salvage_corrupt_records: bool = false,
};

pub const ReplayFailureKind = enum {
    deserialize_failed,
    checksum_mismatch,
};

pub const ReplayFailure = struct {
    artifact: []const u8 = "wal/ts.wal",
    lsn: u64,
    kind: ReplayFailureKind,
};

/// Manages WAL record persistence by delegating append-only storage to
/// the external wal library (gitlab.com/devnw/zig/wal).
///
/// ## Durability semantics
///
/// The underlying `wal_lib.WriteAheadLog` is opened with `manual_sync =
/// true`, so `appendRecord` does NOT issue an fsync — it just writes
/// the serialised record into the WAL's page cache and returns the
/// assigned LSN. Durability requires a separate, explicit `sync()`
/// call (delegated to `wal_lib.WriteAheadLog.sync`, which issues the
/// fsync against the underlying file).
///
/// This is intentional: the engine batches multiple `appendRecord`
/// calls and issues a single `sync()` at commit time (during `flush()`
/// and `Engine.sync()`), amortising the fsync cost across many
/// appends. Callers who want every record durable on disk before
/// `appendRecord` returns must invoke `sync()` immediately after.
///
/// On `appendRecord` the manager allocates a serialised buffer either
/// on the stack (records ≤ 16 KiB) or on the heap, computes the
/// CRC32C checksum, hands the slice to the WAL library, and returns
/// the LSN the WAL assigned. The LSN is monotonically increasing
/// across all appends.
///
/// ## Concurrency (P-LOCK-005 partial)
///
/// State-mutating methods (`appendRecord`, `sync`, `truncate`) and the
/// read accessors (`currentLsn`, `bytesSinceCompact`, `readFrom`,
/// `forEachFrom*`) take `mu` internally. Today this is redundant —
/// the engine already serialises every WAL touch through `Engine.mu`,
/// so `mu` is uncontended in practice. The infrastructure exists so a
/// future per-shard memtable change can drop `Engine.mu` around the
/// `wal.appendRecord` + memtable insert pair without introducing a
/// lost-update race on `current_lsn` or the underlying WAL file
/// handle. See `docs/PERF_GAP_ANALYSIS.md` P-LOCK-001 / P-LOCK-005.
pub const WalManager = struct {
    allocator: Allocator,
    inner: wal_lib.WriteAheadLog,
    /// LSN of the last record, the same number in the record and in the
    /// log. Never below the manifest checkpoint: a log that lost its
    /// sequence would otherwise restart under it, and recovery skips
    /// everything up to the checkpoint.
    current_lsn: u64,
    /// Internal mutex serialising state-mutating ops (`appendRecord`,
    /// `sync`, `truncate`) and read accessors. By itself this changes
    /// nothing observable today — `Engine.mu` is held across every
    /// WAL touch. It is the prerequisite for releasing `Engine.mu`
    /// around the WAL+memtable phase in a future per-shard memtable
    /// change without creating a lost-update race on `current_lsn`
    /// or the WAL file handle.
    ///
    /// `std.Io.Mutex` to match the rest of the storage engine; the
    /// `io` handle is fetched internally from
    /// `std.Io.Threaded.global_single_threaded` so the public WAL
    /// API stays unchanged. Recursion is avoided via the internal
    /// `*Locked` helpers (e.g. `syncLocked`); public methods take
    /// the lock and delegate.
    mu: std.Io.Mutex = std.Io.Mutex.init,
    /// Set by every append and cleared only by a successful sync, so
    /// `sync` can skip the fdatasync when nothing was written since the
    /// last one (SONNY-6634). `init` starts it set so the first sync
    /// after open still covers records recovered from a previous run.
    /// Guarded by `mu`.
    unsynced: bool = true,
    /// The WAL was replaced by a shorter copy, and the directory has not
    /// been synced since: records synced to the copy may not be found.
    renamed: bool = false,
    /// Number of fdatasyncs issued against `ts.wal` (SONNY-6634).
    sync_count: std.atomic.Value(u64) = .init(0),

    pub fn init(
        allocator: Allocator,
        wal_dir: std.Io.Dir,
        ts_uuid: [16]u8,
        start_lsn: u64,
        config: WalConfig,
    ) !WalManager {
        try ensureTsIdentity(wal_dir, ts_uuid, config.create_identity_if_missing);

        // SONNY-6615 / SONNY-6620: since wal v0.1.24 recovery classifies
        // the record it stops at and fails closed (file untouched) on a
        // key-mode mismatch, a wrong key, or a corrupt record that valid
        // records follow; only a genuine torn tail is truncated.
        var inner = try wal_lib.WriteAheadLog.init(allocator, wal_dir, WAL_FILE, .{
            .encryption_key = config.encryption_key,
            .manual_sync = true,
            .checkpoint = true,
            .salvage_corrupt_records = config.salvage_corrupt_records,
        });
        errdefer inner.deinit();
        // The entries of a new identity file and a new WAL.
        try fs_sync.syncDir(wal_dir);

        return WalManager{
            .allocator = allocator,
            .inner = inner,
            .current_lsn = @max(start_lsn, inner.currentLsn()),
        };
    }

    pub fn deinit(self: *WalManager) void {
        self.inner.deinit();
    }

    const STACK_BUF_SIZE: usize = 16 * 1024;

    /// Append a serialised record to the WAL and return its LSN.
    ///
    /// Concurrency: takes `self.mu`. Safe to call concurrently with
    /// other `WalManager` methods.
    pub fn appendRecord(self: *WalManager, record: *WalRecord) !u64 {
        const io = std.Io.Threaded.global_single_threaded.io();
        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);
        return self.appendRecordLocked(record);
    }

    /// Mutex-held variant of `appendRecord`. Caller MUST hold
    /// `self.mu`. Exists so future intra-manager call sites can
    /// chain without re-acquiring the lock.
    fn appendRecordLocked(self: *WalManager, record: *WalRecord) !u64 {
        // Before the write: a failed append may still have written bytes.
        self.unsynced = true;
        const lsn = self.current_lsn + 1;
        record.lsn = lsn;

        const needed = record.serializedSize();

        if (needed <= STACK_BUF_SIZE) {
            var buf: [STACK_BUF_SIZE]u8 = undefined;
            const n = try record.serializeInto(&buf);
            _ = try self.inner.appendWithLsn(lsn, buf[0..n]);
        } else {
            const buf = try self.allocator.alloc(u8, needed);
            defer self.allocator.free(buf);
            const n = try record.serializeInto(buf);
            _ = try self.inner.appendWithLsn(lsn, buf[0..n]);
        }
        self.current_lsn = lsn;
        return lsn;
    }

    /// Force an fsync against the underlying WAL file. A no-op when
    /// nothing was appended since the last successful sync.
    ///
    /// Concurrency: takes `self.mu`. Safe to call concurrently with
    /// other `WalManager` methods.
    pub fn sync(self: *WalManager) !void {
        const io = std.Io.Threaded.global_single_threaded.io();
        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);
        try self.syncLocked();
    }

    /// Mutex-held variant of `sync`. Caller MUST hold `self.mu`.
    fn syncLocked(self: *WalManager) !void {
        if (self.renamed) {
            try fs_sync.syncDir(self.inner.dir);
            self.renamed = false;
        }
        if (!self.unsynced) return;
        try self.inner.sync();
        self.unsynced = false;
        _ = self.sync_count.fetchAdd(1, .monotonic);
    }

    /// Number of fdatasyncs this manager has issued against `ts.wal`.
    pub fn syncCount(self: *const WalManager) u64 {
        return self.sync_count.load(.monotonic);
    }

    /// Records from `start_lsn` on, by the LSN of the log entry. The copy
    /// inside a record can be lower in logs written before v0.2.28.
    pub fn readFrom(self: *WalManager, start_lsn: u64, allocator: Allocator) ![]WalRecord {
        const io = std.Io.Threaded.global_single_threaded.io();
        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);

        var all_records: std.ArrayList(WalRecord) = .empty;
        errdefer {
            for (all_records.items) |*r| r.deinit(allocator);
            all_records.deinit(allocator);
        }

        const iter_from = if (start_lsn > 0) start_lsn - 1 else 0;
        var iter = try self.inner.iterator(iter_from);
        defer iter.deinit();

        while (try iter.next()) |entry_val| {
            var entry = entry_val;
            defer entry.deinit();

            const result = WalRecord.deserialize(allocator, entry.payload) catch continue;

            if (entry.lsn >= start_lsn) {
                try all_records.append(allocator, result.record);
            } else {
                result.record.deinit(allocator);
            }
        }

        return all_records.toOwnedSlice(allocator);
    }

    /// LSN of the oldest record still in the log.
    pub fn firstLsn(self: *WalManager) !?u64 {
        const io = std.Io.Threaded.global_single_threaded.io();
        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);
        var iter = try self.inner.iterator(0);
        defer iter.deinit();
        var entry = try iter.next() orelse return null;
        defer entry.deinit();
        return entry.lsn;
    }

    pub fn forEachFrom(
        self: *WalManager,
        start_lsn: u64,
        allocator: Allocator,
        ctx: anytype,
        comptime callback: fn (@TypeOf(ctx), *const WalRecord) anyerror!void,
    ) !void {
        // The mutex is held across the whole iteration. In practice
        // this is recovery-only (single-threaded), but a defensive
        // lock here is cheap and prevents a concurrent appendRecord
        // from mutating the WAL underneath the iterator.
        const io = std.Io.Threaded.global_single_threaded.io();
        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);

        const iter_from = if (start_lsn > 0) start_lsn - 1 else 0;
        var iter = try self.inner.iterator(iter_from);
        defer iter.deinit();

        while (try iter.next()) |entry_val| {
            var entry = entry_val;
            defer entry.deinit();

            const result = WalRecord.deserialize(allocator, entry.payload) catch continue;
            defer result.record.deinit(allocator);

            if (entry.lsn >= start_lsn) {
                try callback(ctx, &result.record);
            }
        }
    }

    pub fn forEachFromStrict(
        self: *WalManager,
        start_lsn: u64,
        allocator: Allocator,
        failure: *?ReplayFailure,
        ctx: anytype,
        comptime callback: fn (@TypeOf(ctx), *const WalRecord) anyerror!void,
    ) !void {
        const io = std.Io.Threaded.global_single_threaded.io();
        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);

        failure.* = null;

        const iter_from = if (start_lsn > 0) start_lsn - 1 else 0;
        var iter = try self.inner.iterator(iter_from);
        defer iter.deinit();

        while (try iter.next()) |entry_val| {
            var entry = entry_val;
            defer entry.deinit();

            const result = WalRecord.deserialize(allocator, entry.payload) catch {
                failure.* = .{
                    .lsn = entry.lsn,
                    .kind = .deserialize_failed,
                };
                return error.InvalidFormat;
            };
            defer result.record.deinit(allocator);

            if (result.record.checksum != result.record.computeChecksum()) {
                failure.* = .{
                    .lsn = result.record.lsn,
                    .kind = .checksum_mismatch,
                };
                return error.ChecksumMismatch;
            }

            if (entry.lsn >= start_lsn) {
                try callback(ctx, &result.record);
            }
        }
    }

    /// Compact the WAL up to and including `up_to_lsn`.
    ///
    /// Concurrency: takes `self.mu`. Safe to call concurrently with
    /// other `WalManager` methods.
    pub fn truncate(self: *WalManager, up_to_lsn: u64) !void {
        const io = std.Io.Threaded.global_single_threaded.io();
        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);
        try self.truncateLocked(up_to_lsn);
    }

    /// Mutex-held variant of `truncate`. Caller MUST hold `self.mu`.
    fn truncateLocked(self: *WalManager, up_to_lsn: u64) !void {
        // Also after an error, which does not say how far it got.
        self.renamed = true;
        try self.inner.compact(up_to_lsn);
    }

    /// Returns a snapshot of the WAL's current LSN. The value can be
    /// stale immediately on return if another thread is appending.
    pub fn currentLsn(self: *WalManager) u64 {
        const io = std.Io.Threaded.global_single_threaded.io();
        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);
        return self.current_lsn;
    }

    /// Returns a snapshot of the bytes appended since the last
    /// compaction. The value can be stale immediately on return if
    /// another thread is appending or truncating.
    pub fn bytesSinceCompact(self: *WalManager) u64 {
        const io = std.Io.Threaded.global_single_threaded.io();
        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);
        return self.inner.bytesSinceCompact();
    }
};

fn ensureTsIdentity(wal_dir: std.Io.Dir, ts_uuid: [16]u8, create_if_missing: bool) !void {
    const io = std.Io.Threaded.global_single_threaded.io();
    var stored_uuid: [16]u8 = undefined;
    const bytes_read = blk: {
        const file = wal_dir.openFile(io, TS_IDENTITY_FILE, .{}) catch |err| {
            if (err == error.FileNotFound and create_if_missing) break :blk 0;
            return err;
        };
        defer file.close(io);
        break :blk try file.readPositionalAll(io, &stored_uuid, 0);
    };
    if (bytes_read == 0) {
        // All of it or nothing: a part of an identity is refused below.
        var atomic = try wal_dir.createFileAtomic(io, TS_IDENTITY_FILE, .{
            .permissions = fs_perm.ownerOnlyMode(0o600),
            .replace = true,
        });
        defer atomic.deinit(io);
        try atomic.file.writeStreamingAll(io, &ts_uuid);
        try atomic.file.sync(io);
        return atomic.replace(io);
    }
    if (bytes_read != stored_uuid.len) return error.InvalidData;
    if (!std.mem.eql(u8, &stored_uuid, &ts_uuid)) return error.UuidMismatch;
}

// ---------------------------------------------------------------------------
// WAL open-safety scenarios (SONNY-6615). These pinned the v0.2.21 pre-open
// check; wal v0.1.24 now classifies recovery itself, so they run through
// `WalManager.init`. Engine-level coverage is tests/wal_open_safety.zig.
// ---------------------------------------------------------------------------

const TEST_UUID = [_]u8{0x5C} ** 16;
const TEST_KEY: [32]u8 = [_]u8{0x3C} ** 32;

fn writeTestWal(dir: std.Io.Dir, key: ?[32]u8, payloads: []const []const u8) !void {
    var wal = try wal_lib.WriteAheadLog.init(std.testing.allocator, dir, WAL_FILE, .{ .encryption_key = key });
    defer wal.deinit();
    for (payloads) |p| _ = try wal.append(p);
}

fn readTestWal(dir: std.Io.Dir) ![]u8 {
    const io = std.Io.Threaded.global_single_threaded.io();
    return dir.readFileAlloc(io, WAL_FILE, std.testing.allocator, .unlimited);
}

/// Replace `ts.wal` and drop the checkpoint sidecar so the next open scans it.
fn writeRawTestWal(dir: std.Io.Dir, bytes: []const u8) !void {
    const io = std.Io.Threaded.global_single_threaded.io();
    try dir.writeFile(io, .{ .sub_path = WAL_FILE, .data = bytes });
    dir.deleteFile(io, WAL_FILE ++ ".ckpt") catch |err| switch (err) {
        error.FileNotFound => {},
        else => return err,
    };
}

fn expectWalUnchanged(dir: std.Io.Dir, expected: []const u8) !void {
    const after = try readTestWal(dir);
    defer std.testing.allocator.free(after);
    try std.testing.expectEqualSlices(u8, expected, after);
}

test "WalManager: missing ts.wal opens as an empty WAL" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var mgr = try WalManager.init(std.testing.allocator, tmp.dir, TEST_UUID, 0, .{});
    defer mgr.deinit();
    try std.testing.expectEqual(@as(u64, 0), mgr.currentLsn());
}

test "WalManager: corrupt record found across a scan-window seam is mid-log" {
    // Record 2 is ~1 MiB, so record 3's header straddles the end of the
    // classifier's first 1 MiB scan window; the overlap must still find it.
    const scan_window: usize = 1024 * 1024;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const big = try std.testing.allocator.alloc(u8, scan_window - 20);
    defer std.testing.allocator.free(big);
    @memset(big, 0x61);
    try writeTestWal(tmp.dir, null, &.{ "first", big, "third" });

    const bytes = try readTestWal(tmp.dir);
    defer std.testing.allocator.free(bytes);
    const rec2 = wal_lib.RECORD_HEADER_SIZE + wal_lib.RECORD_CRC_SIZE + "first".len;
    bytes[rec2 + wal_lib.RECORD_HEADER_SIZE + 10] ^= 0xFF;
    try writeRawTestWal(tmp.dir, bytes);

    try std.testing.expectError(error.WalCorrupted, WalManager.init(std.testing.allocator, tmp.dir, TEST_UUID, 0, .{}));
    try expectWalUnchanged(tmp.dir, bytes);

    var mgr = try WalManager.init(std.testing.allocator, tmp.dir, TEST_UUID, 0, .{ .salvage_corrupt_records = true });
    defer mgr.deinit();
    try std.testing.expectEqual(@as(u64, 1), mgr.currentLsn());
    try expectWalUnchanged(tmp.dir, bytes[0..rec2]);
}

test "WalManager: non-monotonic LSN at the end is a torn tail" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try writeTestWal(tmp.dir, null, &.{ "a", "b" });

    const good = try readTestWal(tmp.dir);
    defer std.testing.allocator.free(good);
    var stale: [wal_lib.RECORD_HEADER_SIZE + 1 + wal_lib.RECORD_CRC_SIZE]u8 = undefined;
    wal_lib.record.serializeInto(&stale, 1, "c");
    const bytes = try std.mem.concat(std.testing.allocator, u8, &.{ good, &stale });
    defer std.testing.allocator.free(bytes);
    try writeRawTestWal(tmp.dir, bytes);

    var mgr = try WalManager.init(std.testing.allocator, tmp.dir, TEST_UUID, 0, .{});
    defer mgr.deinit();
    try std.testing.expectEqual(@as(u64, 2), mgr.currentLsn());
    try expectWalUnchanged(tmp.dir, good);
}

test "WalManager: plaintext frame after encrypted records is a mismatch, not a tail" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try writeTestWal(tmp.dir, TEST_KEY, &.{ "a", "b" });

    const good = try readTestWal(tmp.dir);
    defer std.testing.allocator.free(good);
    var injected: [wal_lib.RECORD_HEADER_SIZE + 1 + wal_lib.RECORD_CRC_SIZE]u8 = undefined;
    wal_lib.record.serializeInto(&injected, 3, "c");
    const bytes = try std.mem.concat(std.testing.allocator, u8, &.{ good, &injected });
    defer std.testing.allocator.free(bytes);
    try writeRawTestWal(tmp.dir, bytes);

    try std.testing.expectError(
        error.WalEncryptionMismatch,
        WalManager.init(std.testing.allocator, tmp.dir, TEST_UUID, 0, .{ .encryption_key = TEST_KEY }),
    );
    try expectWalUnchanged(tmp.dir, bytes);
}

test "WalManager: partial first record with nothing else is a torn tail" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try writeTestWal(tmp.dir, TEST_KEY, &.{"only"});
    const bytes = try readTestWal(tmp.dir);
    defer std.testing.allocator.free(bytes);
    try writeRawTestWal(tmp.dir, bytes[0 .. bytes.len - 3]);

    var mgr = try WalManager.init(std.testing.allocator, tmp.dir, TEST_UUID, 0, .{ .encryption_key = TEST_KEY });
    defer mgr.deinit();
    try std.testing.expectEqual(@as(u64, 0), mgr.currentLsn());
    try expectWalUnchanged(tmp.dir, "");
}

test "WalManager: sync skips the fdatasync when nothing was appended since the last one (SONNY-6634)" {
    const allocator = std.testing.allocator;
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();

    var mgr = try WalManager.init(allocator, tmp_dir.dir, [_]u8{0xAB} ** 16, 0, .{});
    defer mgr.deinit();

    // The first sync after open covers whatever recovery found; after
    // that an unchanged WAL has nothing to make durable.
    try mgr.sync();
    try mgr.sync();
    try mgr.sync();
    try std.testing.expectEqual(@as(u64, 1), mgr.syncCount());

    var rec = WalRecord{ .lsn = 0, .record_type = .append_points, .payload = "p", .checksum = 0 };
    _ = try mgr.appendRecord(&rec);
    try mgr.sync();
    try std.testing.expectEqual(@as(u64, 2), mgr.syncCount());

    // Nothing written since: the repeat syncs are skipped.
    try mgr.sync();
    try mgr.sync();
    try std.testing.expectEqual(@as(u64, 2), mgr.syncCount());

    _ = try mgr.appendRecord(&rec);
    _ = try mgr.appendRecord(&rec);
    try mgr.sync();
    try std.testing.expectEqual(@as(u64, 3), mgr.syncCount());
}

test "append records, sync, read back" {
    const allocator = std.testing.allocator;
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();

    const uuid = [_]u8{0xAA} ** 16;

    var mgr = try WalManager.init(allocator, tmp_dir.dir, uuid, 0, .{});
    defer mgr.deinit();

    var rec1 = WalRecord{
        .lsn = 0,
        .record_type = .checkpoint_marker,
        .payload = &[_]u8{},
        .checksum = 0,
    };
    const lsn1 = try mgr.appendRecord(&rec1);
    try std.testing.expect(lsn1 > 0);

    const payload = "page content";
    var rec2 = WalRecord{
        .lsn = 0,
        .record_type = .append_points,
        .payload = payload,
        .checksum = 0,
    };
    const lsn2 = try mgr.appendRecord(&rec2);
    try std.testing.expect(lsn2 > lsn1);

    try mgr.sync();

    const records = try mgr.readFrom(1, allocator);
    defer {
        for (records) |*r| r.deinit(allocator);
        allocator.free(records);
    }

    try std.testing.expectEqual(@as(usize, 2), records.len);
    try std.testing.expectEqual(@as(u64, 1), records[0].lsn);
    try std.testing.expectEqual(wal_record.WalRecordType.checkpoint_marker, records[0].record_type);
    try std.testing.expectEqual(@as(u64, 2), records[1].lsn);
    try std.testing.expectEqualStrings(payload, records[1].payload);
}
