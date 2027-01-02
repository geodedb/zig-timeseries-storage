// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros

const std = @import("std");
const Allocator = std.mem.Allocator;
const types = @import("types.zig");
const limits = @import("limits.zig");
const crypto_backend = @import("crypto_backend");
const wal_manager = @import("wal_manager.zig");
const manifest = @import("manifest.zig");
const memtable = @import("memtable.zig");
const segment = @import("segment.zig");
const iterator = @import("iterator.zig");
const compaction = @import("compaction.zig");
const safety = @import("safety.zig");
const thread_pool = @import("thread_pool");
const wal_record = @import("wal_record.zig");
const log = std.log.scoped(.timeseries_storage);

/// Number of level-0 segments that triggers a compaction job.
/// Chosen to match the level-0 fan-in used by typical LSM designs;
/// keeps the read amplification on L0 bounded while still amortizing
/// compaction work over enough memtable flushes to matter.
const kL0CompactionThreshold: usize = 4;

/// Number of level-1 segments that triggers an L1->L2 compaction job
/// (P-COMP-002). Picked larger than `kL0CompactionThreshold` so the
/// (more expensive) L1 merge runs less often than the L0 merge but
/// still bounds the L1 segment count to a constant — without this
/// trigger, L1 segments accumulate linearly with engine lifetime and
/// every query pays a linearly-growing segment-scan cost (compounds
/// with the per-series-index gap closed by P-ALGO-001).
const kL1CompactionThreshold: usize = 8;

/// Compute the per-series ArrayList capacity hint for a fresh
/// memtable, given the engine's `max_memtable_points` budget and the
/// expected number of distinct series. The hint floors at 64 so
/// wide-cardinality workloads (`expected_series` >> max_memtable_points)
/// don't end up with degenerate single-digit per-series buffers that
/// must double on every batch.
///
/// ENT-002 / ENT-005. Returns 0 when `expected_series == 0` so the
/// memtable falls back to the historical lazy-grow path.
fn computePointsPerSeriesHint(max_memtable_points: usize, expected_series: usize) usize {
    if (expected_series == 0) return 0;
    return @max(64, max_memtable_points / expected_series);
}

/// Default capacity of the per-engine SegmentReader LRU cache.
/// Each cache slot holds an open file descriptor + a small bookkeeping
/// struct (~48 bytes). 64 entries is a comfortable default — large
/// enough to keep the hot working set warm across queries, small enough
/// to stay well under default per-process FD limits even when several
/// engines share a process. Closes the LRU dimension of P-MEM-006.
pub const DEFAULT_SEGMENT_READER_CACHE_CAPACITY: usize = 64;

/// How often compaction tries a segment the system cannot read before it
/// leaves the segment out, and after how many flushes it tries again.
const kUnreadableLimit: u32 = 3;
const kUnreadableRetry: u32 = 16;

/// A segment compaction leaves out.
pub const SetAside = struct {
    segment_id: u64,
    reason: enum { damaged, unreadable },
};

const Failing = struct {
    id: u64,
    failures: u32 = 0,
    /// Flushes left until compaction takes the segment again.
    wait: u32 = 0,
};

/// Tells waiters on `Engine.mu` that a worker has finished. Like a condition
/// variable, but a wait also ends after `recheck_ms`, because nobody can
/// signal that the pool cancelled a worker.
const DoneSignal = struct {
    epoch: std.atomic.Value(u32) = .init(0),

    const recheck_ms = 100;

    pub fn waitUncancelable(self: *DoneSignal, io: std.Io, mu: *std.Io.Mutex) void {
        const epoch = self.epoch.load(.acquire);
        mu.unlock(io);
        // Woken, timed out or cancelled: the caller looks again.
        io.futexWaitTimeout(u32, &self.epoch.raw, epoch, .{ .duration = .{
            .raw = .fromMilliseconds(recheck_ms),
            .clock = .awake,
        } }) catch {};
        mu.lockUncancelable(io);
    }

    fn broadcast(self: *DoneSignal, io: std.Io) void {
        _ = self.epoch.fetchAdd(1, .release);
        io.futexWake(u32, &self.epoch.raw, std.math.maxInt(u32));
    }
};

/// Bounded LRU cache of open `SegmentReader` handles, indexed by
/// segment id (P-IO-001 / P-MEM-006). Avoids reopening the same
/// segment file across successive queries.
///
/// Concurrency: every public method takes the internal mutex. Entries
/// carry a refcount; eviction only removes entries whose refcount is
/// zero, so a reader is never closed out from under an in-flight
/// query. The cache is invalidated on compaction (`invalidate(id)`).
const SegmentReaderCache = struct {
    const Entry = struct {
        reader: segment.SegmentReader,
        id: u64,
        /// Number of outstanding `acquire` callers. Eviction is gated
        /// on refcount == 0 — a reader currently being read by a query
        /// cannot be evicted.
        refcount: u32,
        /// LRU position counter; higher = more recently used. Filled in
        /// from `tick` on every acquire so eviction can pick the
        /// numerically smallest one.
        last_used: u64,
        /// The segment is gone; the last `release` closes the reader.
        retired: bool = false,
    };

    allocator: Allocator,
    mu: std.Io.Mutex = std.Io.Mutex.init,
    /// Entries have an address of their own: the map moves its values when
    /// it grows, and borrowers hold a pointer to the reader.
    entries: std.AutoHashMapUnmanaged(u64, *Entry) = .{},
    capacity: usize,
    tick: u64 = 0,

    fn init(allocator: Allocator, capacity: usize) SegmentReaderCache {
        return .{ .allocator = allocator, .capacity = capacity };
    }

    fn deinit(self: *SegmentReaderCache) void {
        var it = self.entries.iterator();
        while (it.next()) |kv| self.destroyEntry(kv.value_ptr.*);
        self.entries.deinit(self.allocator);
    }

    fn destroyEntry(self: *SegmentReaderCache, entry: *Entry) void {
        entry.reader.deinit();
        self.allocator.destroy(entry);
    }

    /// Borrow a reader for segment `id`. If absent, opens the file at
    /// `path` and inserts it; if full, evicts the LRU entry whose
    /// refcount is zero. Returns a pointer to the borrowed reader.
    /// Caller MUST balance with `release(id)` exactly once.
    ///
    /// `encryption` (optional) is passed through to
    /// `SegmentReader.initWithEncryption` on a cache miss. Cache
    /// hits return whichever reader was previously inserted —
    /// callers MUST NOT mix encrypted and plaintext access patterns
    /// for the same segment id.
    fn acquire(
        self: *SegmentReaderCache,
        io: std.Io,
        id: u64,
        path: []const u8,
        encryption: ?segment.EncryptionContext,
        point_count: u64,
    ) !*segment.SegmentReader {
        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);

        if (self.entries.get(id)) |entry| {
            self.tick += 1;
            entry.last_used = self.tick;
            entry.refcount += 1;
            return &entry.reader;
        }

        // Miss: must open. Evict-then-insert order matters — we evict
        // FIRST so the new entry has somewhere to live without growing
        // the map past capacity. evictLruLocked is a no-op when the
        // map is below capacity.
        try self.evictLruLocked();

        try self.entries.ensureUnusedCapacity(self.allocator, 1);
        const entry = try self.allocator.create(Entry);
        errdefer self.allocator.destroy(entry);
        self.tick += 1;
        var reader = try segment.SegmentReader.initWithEncryption(self.allocator, path, encryption);
        errdefer reader.deinit();
        // Once per open: a query must not answer from a damaged file.
        try reader.verify(point_count);
        entry.* = .{
            .reader = reader,
            .id = id,
            .refcount = 1,
            .last_used = self.tick,
        };
        self.entries.putAssumeCapacityNoClobber(id, entry);
        return &entry.reader;
    }

    /// Release a previously-acquired reader. Decrements the entry's
    /// refcount; the reader remains open in the cache for reuse.
    fn release(self: *SegmentReaderCache, io: std.Io, id: u64) void {
        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);
        const entry = self.entries.get(id) orelse return;
        if (entry.refcount > 0) entry.refcount -= 1;
        if (entry.retired and entry.refcount == 0) {
            _ = self.entries.remove(id);
            self.destroyEntry(entry);
        }
    }

    /// Drop the cached reader for `id` (if any) and close its file, at
    /// once or with the last `release`. Compaction and retention call this
    /// after the manifest no longer lists the segment.
    fn invalidate(self: *SegmentReaderCache, io: std.Io, id: u64) void {
        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);
        const entry = self.entries.get(id) orelse return;
        if (entry.refcount > 0) {
            entry.retired = true;
            return;
        }
        _ = self.entries.remove(id);
        self.destroyEntry(entry);
    }

    /// Evict the LRU entry (smallest `last_used`) whose refcount is
    /// zero, if the cache is at or above capacity. Holds the mutex.
    /// No-op if no eviction is needed or no eligible entry exists.
    fn evictLruLocked(self: *SegmentReaderCache) !void {
        if (self.entries.count() < self.capacity) return;

        var victim_id: ?u64 = null;
        var victim_ts: u64 = std.math.maxInt(u64);
        var it = self.entries.iterator();
        while (it.next()) |kv| {
            const entry = kv.value_ptr.*;
            if (entry.refcount != 0) continue;
            if (entry.last_used < victim_ts) {
                victim_ts = entry.last_used;
                victim_id = kv.key_ptr.*;
            }
        }

        if (victim_id) |id| {
            if (self.entries.fetchRemove(id)) |kv| self.destroyEntry(kv.value);
        }
        // No-op if every entry is borrowed: we let the cache exceed
        // its bound temporarily rather than block. The next query
        // returning a borrow will allow eviction on the next miss.
    }
};

/// Monotonic-clock nanoseconds helper used by the observability
/// counters (P-OBS-001). Uses the `.awake` clock (Linux:
/// `CLOCK_MONOTONIC`) so NTP slews and wall-clock adjustments do
/// not produce negative deltas that would underflow the unsigned
/// counters.
///
/// Each call is a `clock_gettime` (~30 ns on x86_64) — cheap enough
/// that we can stamp every `appendPoints`, `queryPoints`,
/// `flushInternal`, and compaction boundary without measurable
/// overhead. The same helper is used by the bench framework, so the
/// engine and the bench numbers share a clock source.
fn nowMonotonicNs() u64 {
    const io = std.Io.Threaded.global_single_threaded.io();
    const ts = std.Io.Clock.Timestamp.now(io, .awake).raw.nanoseconds;
    return if (ts < 0) 0 else @intCast(ts);
}

/// Engine-level error set, unioning the named sets from each module
/// the engine builds on plus a handful of engine-only conditions.
///
/// In practice most engine APIs still return inferred error sets
/// (`!T`) because they also produce allocator and file-system
/// errors whose union would balloon the surface. This set is the
/// canonical place for callers who want to discriminate
/// timeseries-storage failures from generic IO.
pub const EngineError = wal_manager.WalError || segment.SegmentError || manifest.ManifestError || error{
    /// `EngineConfig.data_dir` was empty.
    InvalidDataDir,
    /// `EngineConfig.data_dir` contained a `..` component.
    PathTraversal,
    /// `appendPoints` was called with more than `limits.MAX_APPEND_BATCH_POINTS`.
    BatchTooLarge,
    /// A memtable could not be written to a segment. It is kept in
    /// memory and in the WAL. Returned by `flush`, and by `appendPoints`
    /// when no memtable has room left.
    FlushFailed,
    /// A segment file referenced by the manifest is missing on disk.
    SegmentFileMissing,
    /// A segment file is present but does not start with `SEGMENT_MAGIC`
    /// or is otherwise too short to be valid.
    SegmentCorrupted,
    /// An encrypted (TSSEG003) segment was opened with the wrong key,
    /// no key, or its AES-GCM tag check failed. Closes GAP-0001.
    DecryptionFailed,
    /// A plaintext (TSSEG002) segment was opened when the engine
    /// was configured with an encryption key. Indicates a missing
    /// migration step or a mixed-mode data directory.
    UnexpectedPlaintextSegment,
    /// `EngineConfig.access_controller` refused an operation.
    /// Surfaced by `appendPoints` and `queryPoints` when the
    /// pluggable seam returns this error from `check`. Adapters
    /// MAY return any error from `check`; the engine treats them
    /// all identically (propagate unchanged) — `AccessDenied` is
    /// the convention used by the reference
    /// `DenyAllAccessController` and by callers wiring a custom
    /// authoriser. Closes GAP-0002 / SEC-007.
    AccessDenied,
    /// `appendPoints` received a point whose timestamp falls
    /// before the engine's running per-series watermark while
    /// `EngineConfig.allow_cross_segment_ooo == false`. Closes
    /// GAP-0010. Permissive mode (the default) never returns this
    /// error; OoO points land in the active memtable and are
    /// reconciled at compaction time.
    OutOfOrderTimestamp,
};

/// WAL durability mode (P-IO-002).
///
/// Trade-off:
///
/// * `batch` (default): `appendPoints` does NOT call `wal.sync()`.
///   The engine spawns a background syncer thread that fsyncs the
///   WAL every `wal_sync_interval_ms` milliseconds. Maximises
///   throughput at the cost of up to `wal_sync_interval_ms` of
///   data loss on a crash between syncs. Matches the historical
///   pre-F-6 behaviour.
/// * `per_call`: `appendPoints` calls `wal.sync()` before returning.
///   Lower throughput (one fsync per call), but a successful return
///   means the record is durable on disk — no data loss on crash.
///
/// Callers who want write-ahead durability without per-call cost
/// should keep the default `batch` mode and shorten
/// `wal_sync_interval_ms`. Callers who treat every appendPoints
/// return as a durability fence (replication ack, two-phase commit,
/// etc.) should use `per_call`.
pub const DurabilityMode = enum { batch, per_call };

/// WAL recovery policy.
///
/// - `fail_closed` (default): any deserialisation failure or CRC32C
///   checksum mismatch encountered while replaying the WAL on
///   `Engine.init` aborts the open and surfaces the error
///   (`error.InvalidFormat` / `error.ChecksumMismatch`). This is the
///   safe default: silent data loss is invisible to operators, so we
///   refuse to start rather than pretend the WAL was clean.
/// - `salvage`: tolerate corrupt or non-deserialisable records by
///   falling back to the lossy `readFrom` path; the operator opts in
///   to a best-effort recovery that may drop records past the first
///   bad one. Intended for forensic recovery, not production use.
///
/// Before replay, the wal file itself is vetted (SONNY-6615). Under
/// both policies a key-mode mismatch fails with `WalEncryptionMismatch`,
/// a wrong key with `WalAuthFailed`, and a torn tail is truncated from
/// the first bad record onward. A corrupt record that valid records
/// follow fails with `WalCorrupted` under `fail_closed`; under `salvage`
/// the log is cut at that record, provided a valid record precedes it.
/// A failed open never modifies `ts.wal`.
pub const WalRecoveryPolicy = enum { fail_closed, salvage };

/// Background-worker error phase. Surfaces *which* worker (flush vs
/// compaction vs WAL recovery) the error came from, so a single
/// callback can route by phase. WAL recovery currently fails fast in
/// `Engine.init` rather than through this callback; the variant is
/// reserved so a future async-recovery path can use it without an
/// ABI break.
pub const BgPhase = enum { flush, compaction, wal_recovery };

/// Optional error callback. Invoked by background workers under the
/// engine's internal lock when they encounter a non-fatal error. The
/// callback MUST NOT call back into the engine on the same thread
/// (that would deadlock). Set to `null` (the default) to use the
/// built-in `last_background_error` slot only.
pub const ErrorCallback = *const fn (ctx: *anyopaque, phase: BgPhase, err: anyerror) void;

/// Operations the access controller can authorise. Discriminator is
/// kept narrow on purpose: the engine has exactly two
/// caller-visible per-series operations (read and write), and adding
/// more would require corresponding callbacks in every adapter that
/// implements `AccessController.check`. Future fan-out (e.g. a
/// distinct `admin` op for retention/compaction) can extend this
/// enum without breaking the binary contract.
pub const AccessOp = enum {
    /// `appendPoints` — writer-side. Triggered before any WAL or
    /// memtable mutation, so a denied check leaves the engine state
    /// untouched.
    append,
    /// `queryPoints` — reader-side. Triggered before any segment
    /// reader is acquired or memtable scanned.
    query,
};

/// Pluggable per-call authorisation seam (GAP-0002 / SEC-007).
///
/// The engine itself has no concept of tenants, users, or scopes —
/// those live in the calling adapter (Geode, an HTTP layer, etc.).
/// `AccessController` is the seam that lets that adapter veto an
/// individual `appendPoints` or `queryPoints` call BEFORE the engine
/// mutates any state.
///
/// Threading: `check` is called WITHOUT the engine's internal mutex
/// held. Implementations are free to take their own locks, do I/O,
/// or call into a remote ACL service — anything except call back
/// into the originating `Engine` (which would deadlock).
///
/// Failure: returning any error (the convention is
/// `error.AccessDenied` for a clean reject) propagates out of
/// `appendPoints` / `queryPoints` unchanged. The engine surfaces
/// no error of its own at this layer.
///
/// Two reference adapters live alongside this declaration:
///   * `PermissiveAccessController` — always allows. Wire this when
///     wiring up the seam in a single-tenant deployment where
///     authorisation already happens in a higher layer.
///   * `DenyAllAccessController` — always denies. Useful in tests
///     and in fail-closed defaults.
pub const AccessController = struct {
    /// Opaque caller context passed back to `check`. May be null.
    ctx: ?*anyopaque = null,
    /// Authorisation entry point. Implementations should return
    /// `error.AccessDenied` (or any other error) to refuse the
    /// operation; returning `void` accepts it. The engine does NOT
    /// retry on transient failures — adapters that need retry
    /// semantics must layer them above this seam.
    check: *const fn (
        ctx: ?*anyopaque,
        op: AccessOp,
        series_id: types.SeriesId,
    ) anyerror!void,
};

/// Reference `AccessController` implementation that allows every
/// call. Equivalent to leaving `EngineConfig.access_controller`
/// null, but exposed as a value so it can be passed to APIs that
/// want a concrete non-null seam.
pub const PermissiveAccessController = AccessController{
    .ctx = null,
    .check = struct {
        fn check(_: ?*anyopaque, _: AccessOp, _: types.SeriesId) anyerror!void {
            return;
        }
    }.check,
};

/// Reference `AccessController` that denies every call with
/// `error.AccessDenied`. Used in tests and as a fail-closed
/// default when wiring custody adapters that have not yet
/// supplied a real implementation.
pub const DenyAllAccessController = AccessController{
    .ctx = null,
    .check = struct {
        fn check(_: ?*anyopaque, _: AccessOp, _: types.SeriesId) anyerror!void {
            return error.AccessDenied;
        }
    }.check,
};

/// Derive an unguessable `SeriesId` from a `(tenant, app_key, key)`
/// triple via HMAC-SHA256 (GAP-0002 / SEC-008).
///
/// Background: the engine stores `SeriesId` as a raw `u128`. When
/// callers derive the ID deterministically from `(tenant_id, metric)`
/// — a common pattern — an attacker who learns the derivation can
/// enumerate every series in the namespace. The opaque-ID design
/// pattern routes the deterministic input through a keyed PRF so
/// the on-disk ID is uncorrelated with its plaintext inputs.
///
/// Construction:
///   HMAC-SHA256(key, tenant_le || app_key_le)[0..16] → u128
///
/// Properties:
///   * Same `(tenant, app_key, key)` always produces the same ID
///     (deterministic — required so the writer and the reader can
///     find each other's series).
///   * Without the key, the relationship between `(tenant, app_key)`
///     and the resulting `SeriesId` is computationally hidden
///     (HMAC PRF security).
///   * Truncation to 128 bits is acceptable: HMAC-SHA256 is a PRF,
///     and the 128-bit truncation leaves a comfortable margin
///     against birthday collisions at realistic series counts
///     (2^64 / day is far above any conceivable workload).
///
/// Callers (e.g. Geode) own the per-tenant key. The engine never
/// sees or stores it. This function is a pure helper — no engine
/// state is consulted.
///
/// Security: rotate the `key` to invalidate previously-derived
/// IDs (effectively a per-tenant kill switch). The `tenant_id` and
/// `app_key` portions are caller-chosen and treated as opaque
/// 64-bit values; collision-resistance is delivered by the PRF, not
/// by their internal structure.
pub fn opaqueSeriesId(tenant: u64, app_key: u64, key: [32]u8) types.SeriesId {
    var input: [16]u8 = undefined;
    std.mem.writeInt(u64, input[0..8], tenant, .little);
    std.mem.writeInt(u64, input[8..16], app_key, .little);

    var mac: [32]u8 = undefined;
    // FIPS-0006b: opaque series-id keyed HMAC-SHA256 PRF via the seam.
    // opaqueSeriesId has no error channel, so @panic on the impossible OpenSSL
    // failure matches the seam contract; the std backend never errors.
    _ = crypto_backend.Mac.hmac(.sha256, &key, &input, &mac) catch @panic("series-id hmac failed");

    // Take the first 16 bytes (128 bits) of the HMAC output as the
    // little-endian encoding of the u128 SeriesId. Endianness here
    // is a presentation detail — the engine treats SeriesId as an
    // opaque integer.
    return std.mem.readInt(u128, mac[0..16], .little);
}

/// Canonical engine configuration. The only configuration surface a
/// caller needs to construct an `Engine`. Replaces both the template
/// `root.Config` (removed in Phase B-1) and the unused `types.StoreConfig`.
pub const EngineConfig = struct {
    /// Filesystem directory where the manifest, WAL, and segment files
    /// live. Must exist before `Engine.init`; the engine does not create
    /// it for you (the CLI / example wrappers do).
    ///
    /// Must be a non-empty string. Strongly prefer absolute paths;
    /// relative paths (e.g. those produced by `std.testing.tmpDir`)
    /// are accepted for test convenience. Paths containing `..`
    /// substrings are rejected with `error.PathTraversal` to defang
    /// `data_dir = "../../etc"`-style misuse before it reaches the
    /// filesystem.
    data_dir: []const u8,
    /// Soft limit on the number of points held in the active memtable
    /// before a background flush is triggered. Higher values amortize
    /// flush cost but increase peak memory and replay time after a crash.
    max_memtable_points: usize = 100_000,
    /// When true, the WAL identity file (`ts.uuid`) is created on first
    /// open. When false, opening a fresh `data_dir` without an existing
    /// identity returns `error.FileNotFound`.
    create_identity_if_missing: bool = true,
    /// How `Engine.init` should respond to a corrupt WAL record during
    /// replay. See `WalRecoveryPolicy` for details.
    wal_recovery: WalRecoveryPolicy = .fail_closed,
    /// Optional callback invoked when a background worker encounters
    /// an error. When `null`, errors are still recorded in
    /// `last_background_error` (drainable via `lastBackgroundError`).
    error_callback: ?ErrorCallback = null,
    /// Opaque context handed to `error_callback`. Ignored when
    /// `error_callback` is null.
    error_callback_ctx: ?*anyopaque = null,
    /// Optional AES-256-GCM encryption key (32 bytes) used for
    /// transparent data encryption (TDE) of every on-disk artefact:
    /// WAL records, segment blocks (TSSEG003), and the manifest
    /// (TSMNF002). When `null` (the default), every layer stays
    /// plaintext.
    ///
    /// Closes GAP-0001 / SEC-006 in full: the WAL, segment, and
    /// manifest paths all derive their per-record nonces and AAD
    /// domain-separation tags from this single operator-supplied key.
    /// AAD design (segments: `"seg" || segment_id || block_index`,
    /// manifest: `"mnf" || counter`) prevents cross-context
    /// ciphertext reuse: a stolen segment block cannot be replayed as
    /// a manifest block, and vice versa, even though they share the
    /// same 32-byte master key.
    ///
    /// Security: callers MUST keep the key consistent across opens.
    /// Reopening the same `data_dir` with a different key (or no
    /// key, when the artefacts were written with one) fails closed:
    /// WAL replay drops records, the manifest returns
    /// `error.DecryptionFailed`, and segment reads return the same.
    ///
    /// Operators rotating keys must drive a full read-and-re-encrypt
    /// migration (out of scope for the engine itself).
    encryption_key: ?[32]u8 = null,
    /// Age-based retention. When set, `Engine.pruneExpired` removes
    /// any whole segment whose `max_ts < (now - retention_max_age_ms)`.
    /// Treated as milliseconds because the spec's recommended ts
    /// unit is "ms since the Unix epoch" (see `Point.ts`). Callers
    /// using a different unit must scale accordingly.
    ///
    /// `null` disables retention; segments are kept until explicitly
    /// removed. Closes GAP-0004 (age-based pruning).
    retention_max_age_ms: ?i64 = null,
    /// Override for the "current time" reference used by
    /// `pruneExpired`. Defaults to `null`, meaning the engine reads
    /// the system real-time clock at prune time. Exposed primarily
    /// so tests can drive deterministic cutoffs without sleeping.
    retention_now_override: ?i64 = null,

    /// WAL durability mode. See `DurabilityMode` for the trade-off
    /// matrix. Default is `.batch` (high throughput, periodic
    /// background syncer). Closes P-IO-002.
    durability_mode: DurabilityMode = .batch,

    /// Interval, in milliseconds, between background WAL fsyncs in
    /// `.batch` mode. Ignored in `.per_call` mode. Lower values
    /// reduce the worst-case data-loss window at the cost of more
    /// fsync syscalls per second. Defaults to 100 ms — fast enough
    /// to bound data loss to "barely noticeable", slow enough to
    /// amortise the fsync cost across thousands of appends on
    /// typical workloads.
    wal_sync_interval_ms: u32 = 100,

    /// Cross-segment out-of-order write policy (GAP-0010).
    ///
    /// When `true` (the default), `appendPoints` accepts a point
    /// whose timestamp falls earlier than the `max_ts` of an
    /// existing sealed segment for the same series. The new point
    /// lands in the active memtable and, on the next flush, produces
    /// an overlapping segment that compaction's overlap-aware merge
    /// folds back into time order — same-timestamp collisions
    /// resolve under last-write-wins (newer LSN wins).
    ///
    /// When `false`, `appendPoints` returns
    /// `error.OutOfOrderTimestamp` if any input point's `ts` is
    /// less than the engine's running per-series watermark. Use
    /// this when the upstream system guarantees monotonic time and
    /// any out-of-order arrival is a bug.
    ///
    /// Storage cost: in permissive mode, occasional OoO writes are
    /// O(1) on the write path but trigger an extra merge during
    /// the next compaction. In strict mode the engine never
    /// produces overlapping segments and compaction stays a clean
    /// L0->L1 fan-in. Closes GAP-0010.
    allow_cross_segment_ooo: bool = true,

    /// Optional pluggable authorisation seam (GAP-0002 / SEC-007).
    /// When set, `Engine.appendPoints` and `Engine.queryPoints`
    /// route every call through `access_controller.check(...)`
    /// before mutating any state. When `null` (the default), all
    /// operations are allowed — preserves backward compatibility
    /// with callers that already enforce authorisation in a layer
    /// above the engine.
    ///
    /// Rationale: tenant catalogs, ACL stores, and identity
    /// providers belong outside the storage engine. This seam is
    /// the minimum boundary the engine needs to expose so an
    /// adapter (Geode, an HTTP layer, etc.) can veto a hostile
    /// `appendPoints` or `queryPoints` call BEFORE any WAL or
    /// memtable mutation lands. The engine itself never enforces
    /// tenancy; it only honours the adapter's decision.
    ///
    /// Threading: `check` runs WITHOUT the engine lock held.
    /// Implementations must NOT call back into the originating
    /// `Engine` from `check` (that would deadlock).
    ///
    /// See `PermissiveAccessController` and `DenyAllAccessController`
    /// for reference implementations.
    access_controller: ?AccessController = null,

    /// Optional caller-supplied IO context. When `null` (default),
    /// `Engine.init` constructs a `std.Io.Threaded` with default
    /// options (async_limit = cpu_count - 1, concurrent_limit =
    /// unlimited) and OWNS it — the context is torn down by
    /// `Engine.deinit`. When non-null, the engine BORROWS this
    /// handle; the caller retains ownership and the underlying
    /// context must outlive the engine.
    ///
    /// Replaces the previous `std.Io.Threaded.global_single_threaded`
    /// usage. The global is a process-wide singleton with
    /// `async_limit = .nothing` and `concurrent_limit = .nothing`,
    /// which serialises every storage I/O call onto one async slot.
    /// Routing engine I/O through a per-engine multi-threaded
    /// context lets reads and writes overlap on a real thread pool,
    /// which is what P-IO-004 calls for. Closes P-IO-004.
    io: ?std.Io = null,

    /// Queries over blocks with unrepairable timestamps. A block is still
    /// selected by the time range in its header, its points then by their
    /// decoded timestamp. Compaction never merges such a block.
    legacy_timestamps: LegacyTimestampPolicy = .fail,
};

/// What a query returns for a block written before TSSEG004 that lost
/// timestamp bits and cannot be repaired.
pub const LegacyTimestampPolicy = enum {
    /// `error.LegacyTimestampMismatch`.
    fail,
    /// The points as decoded, sorted: right values, timestamps that can be
    /// wrong. `StatsSnapshot.legacy_blocks_as_decoded` counts the blocks.
    as_decoded,
};

/// Backwards-compatible alias. New code should use `EngineConfig`.
pub const Config = EngineConfig;

/// Point-in-time snapshot of the engine's observability counters.
///
/// Closes P-OBS-001 (and completes the metrics-counters portion of
/// SEC-014). Counters cover the four hot paths — ingest, query,
/// flush, compaction — plus two reliability flags (`wal_records_dropped`
/// and `segment_integrity_failures`) that operators most often
/// reach for when triaging.
///
/// Every count and total is read via `.load(.acquire)` on the
/// matching atomic counter (P-LOCK-005 partial). The snapshot is
/// per-field consistent but NOT a single atomic read across the
/// struct — derived ratios (`*_total_ns / *_count`) can briefly
/// disagree if a writer is mid-update during the snapshot. The
/// snapshot is a value type; callers can hold onto it across
/// engine ops without fear of mutation.
///
/// All durations are in nanoseconds, sourced from the `.awake`
/// monotonic clock (see `nowMonotonicNs`). The clock is cheap enough
/// (~30 ns per read) that instrumenting every `appendPoints` call is
/// unmeasurable next to the WAL fsync amortised cost.
pub const StatsSnapshot = struct {
    /// Number of completed `appendPoints` calls (regardless of point
    /// count). Bumps after the memtable insert succeeds; failed calls
    /// are not counted.
    append_count: u64,
    /// Total number of points accepted across all `appendPoints`
    /// calls. Roughly correlates with ingest throughput.
    append_points: u64,
    /// Cumulative wall time spent inside `appendPoints` (including
    /// WAL append, memtable insert, and any flush-trigger work).
    append_total_ns: u64,

    /// Number of completed `queryPoints` calls. A call is counted on
    /// successful return regardless of the number of points yielded.
    query_count: u64,
    /// Cumulative wall time spent inside `queryPoints` (planning +
    /// disk reads + decode + iterator construction). Iteration time
    /// AFTER the call returns is not measured here.
    query_total_ns: u64,
    /// Total number of points returned across all `queryPoints`
    /// calls (counted by the engine as it filters and copies blocks
    /// into the merge iterator). Useful for read-throughput metrics.
    query_points_returned: u64,

    /// Number of memtable -> segment flushes that completed (success
    /// OR failure). Increments inside `flushInternal` just before
    /// `done_cv.broadcast`.
    flush_count: u64,
    /// Cumulative wall time spent inside `flushInternal` (the
    /// per-flush worker body — encode, write, fsync, manifest commit).
    flush_total_ns: u64,

    /// Number of compaction passes that completed (success OR
    /// failure), across every tier. Increments inside the background
    /// `compactionWorker` (which dispatches to either `compactL0` or
    /// `compactL1` per P-COMP-002) and inside `compactL0Forced` (the
    /// synchronous `compactAll` path).
    compaction_count: u64,
    /// Cumulative wall time spent inside compaction worker bodies.
    compaction_total_ns: u64,

    /// Number of WAL records the engine has explicitly dropped (e.g.
    /// payload-level malformed records in `applyWalRecord`). Hard
    /// failures bubble up as errors; this counter only tracks the
    /// silent drop path.
    wal_records_dropped: u64,
    /// Number of segment-integrity failures (`SegmentFileMissing`,
    /// `SegmentCorrupted`, `BlockCorrupted`) the engine has reported
    /// via the background error pipeline. Bumps on every recorded
    /// failure, NOT every read attempt.
    segment_integrity_failures: u64,
    /// Number of post-flush WAL compactions the wal library refused
    /// (`WalEncryptionMismatch` / `WalAuthFailed` / `WalCorrupted`)
    /// because some byte of `ts.wal` is not part of a valid record.
    /// Non-fatal (SONNY-6622): the flush is durable, the WAL file is
    /// untouched and stays usable, and the next open reports or (for a
    /// torn tail) truncates the damage. A non-zero value means the WAL
    /// is not being reclaimed and should be investigated.
    wal_compactions_refused: u64 = 0,
    /// Number of times a query returned a block under
    /// `LegacyTimestampPolicy.as_decoded` that the default refuses.
    legacy_blocks_as_decoded: u64 = 0,
    /// 1 when this open found the newer manifest slot damaged and used the
    /// older one: what the last publish before it recorded is not known,
    /// and segments written since are not in the list.
    manifest_fallbacks: u64 = 0,
    /// Segments compaction has set aside, damaged or unreadable.
    segments_set_aside: u64 = 0,
};

/// Internal, lock-free counter storage for `Engine`. Each field
/// mirrors the same-named field in `StatsSnapshot` but is held as
/// `std.atomic.Value(u64)` so updates do NOT require the engine
/// lock. Reads use `.load(.acquire)`; writes use
/// `.fetchAdd(value, .release)`.
///
/// Partial P-LOCK-005: lifting the three append-path counter
/// updates out from under `Engine.mu` shrinks the lock-hold window
/// of `appendPoints`. The win is small per call (3 × ~1 ns) but
/// removes a hard dependency on the engine lock and keeps the
/// observability path independent from the writer lock.
pub const EngineCounters = struct {
    append_count: std.atomic.Value(u64) = .init(0),
    append_points: std.atomic.Value(u64) = .init(0),
    append_total_ns: std.atomic.Value(u64) = .init(0),

    query_count: std.atomic.Value(u64) = .init(0),
    query_total_ns: std.atomic.Value(u64) = .init(0),
    query_points_returned: std.atomic.Value(u64) = .init(0),

    flush_count: std.atomic.Value(u64) = .init(0),
    flush_total_ns: std.atomic.Value(u64) = .init(0),

    compaction_count: std.atomic.Value(u64) = .init(0),
    compaction_total_ns: std.atomic.Value(u64) = .init(0),

    wal_records_dropped: std.atomic.Value(u64) = .init(0),
    segment_integrity_failures: std.atomic.Value(u64) = .init(0),
    wal_compactions_refused: std.atomic.Value(u64) = .init(0),
    legacy_blocks_as_decoded: std.atomic.Value(u64) = .init(0),
    manifest_fallbacks: std.atomic.Value(u64) = .init(0),
    segments_set_aside: std.atomic.Value(u64) = .init(0),

    /// Snapshot every field into a plain-`u64` `StatsSnapshot`.
    /// Each load is `.acquire`; the resulting snapshot is internally
    /// consistent on a per-field basis but NOT a single atomic read
    /// across fields. In practice this matches the previous lock-
    /// based behaviour, which also returned a struct copy.
    pub fn snapshot(self: *const EngineCounters) StatsSnapshot {
        return .{
            .append_count = self.append_count.load(.acquire),
            .append_points = self.append_points.load(.acquire),
            .append_total_ns = self.append_total_ns.load(.acquire),
            .query_count = self.query_count.load(.acquire),
            .query_total_ns = self.query_total_ns.load(.acquire),
            .query_points_returned = self.query_points_returned.load(.acquire),
            .flush_count = self.flush_count.load(.acquire),
            .flush_total_ns = self.flush_total_ns.load(.acquire),
            .compaction_count = self.compaction_count.load(.acquire),
            .compaction_total_ns = self.compaction_total_ns.load(.acquire),
            .wal_records_dropped = self.wal_records_dropped.load(.acquire),
            .segment_integrity_failures = self.segment_integrity_failures.load(.acquire),
            .wal_compactions_refused = self.wal_compactions_refused.load(.acquire),
            .legacy_blocks_as_decoded = self.legacy_blocks_as_decoded.load(.acquire),
            .manifest_fallbacks = self.manifest_fallbacks.load(.acquire),
            .segments_set_aside = self.segments_set_aside.load(.acquire),
        };
    }
};

/// LSM-style time-series storage engine.
///
/// Every mutation is appended to a CRC32C-protected write-ahead log and
/// inserted into an in-memory memtable. When the memtable hits its point
/// threshold it is rotated into a flushing slot and a background worker
/// writes it to an immutable on-disk segment. A second background worker
/// merges level-0 segments into larger level-1 segments to bound read
/// amplification.
///
/// Threading model: `appendPoints`, `flush`, `queryPoints`, and `sync`
/// are safe to call concurrently from multiple threads; they take the
/// engine's internal lock. Background flush and compaction tasks run on
/// the user-supplied `thread_pool.ThreadPool`. `deinit` must not be
/// called concurrently with any other operation.
pub const Engine = struct {
    /// Defence-in-depth tag for thread-pool ctx pointers (SEC-010).
    /// Every type-erased recovery of `*Engine` from a thread callback
    /// uses `safety.castCtx(Engine, ctx)`, which checks this magic
    /// before touching any other field. The constant is stable across
    /// process restarts; see `src/safety.zig` for the threat model and
    /// limitations.
    pub const MAGIC: u32 = safety.Magic.engine;
    magic: u32 = MAGIC,
    /// Exclusive lock protecting every other field on the struct.
    /// Previously a `RwLock`, but the engine's shared-lock usages were
    /// all brief reads that the lock-then-cv wait pattern needs to be
    /// paired with a `Condition`, which `std.Io.Condition` only knows
    /// how to pair with an `Io.Mutex`. Switching to a plain mutex
    /// removes a class of spin loops and simplifies reasoning.
    mu: std.Io.Mutex = std.Io.Mutex.init,
    /// Queries share this lease from segment-list capture through decoding.
    /// Compaction and retention take it exclusively only AFTER publishing,
    /// before cache invalidation/unlink. Never acquire it while holding mu:
    /// queries take the lease before mu, and retirement may wait for queries.
    query_files: std.Io.RwLock = .init,
    /// Broadcast whenever a background flush or compaction worker
    /// clears its in-flight flag (`flushing_mem = null` or
    /// `compaction_running = false`). Waiters in `deinit`, `flush`,
    /// and the back-pressure branch of `appendPoints` use this to
    /// block efficiently instead of `Thread.yield`-spinning. Pair
    /// with `mu`.
    done_cv: DoneSignal = .{},
    /// The pool's own account of the workers: it completes a group also for
    /// a task that a shutdown of the pool cancelled. `*_queued` is set until
    /// the worker starts. Both together tell a cancelled worker, see
    /// `reapCancelledLocked`. Guarded by `mu`.
    flush_group: thread_pool.WaitGroup = .{},
    compaction_group: thread_pool.WaitGroup = .{},
    flush_queued: bool = false,
    compaction_queued: bool = false,
    allocator: Allocator,
    config: EngineConfig,
    wal: wal_manager.WalManager,
    man: manifest.Manifest,
    /// Atomic pointer to the live active memtable (P-LOCK-005). Every
    /// `appendPoints` snapshots this pointer (lock-free), bumps the
    /// memtable's `pending_writers` barrier, and inserts WITHOUT
    /// holding `engine.mu`. Rotation (`maybeTriggerFlushLocked`,
    /// `flush`) is the only writer of this field and always runs
    /// under `engine.mu`, so the swap is single-publisher /
    /// multi-subscriber.
    ///
    /// Lifetime: the OLD pointer is moved to `flushing_mem` on
    /// rotation. The flush worker waits on the rotated memtable's
    /// `waitForQuiescence` before scanning, so a writer that
    /// snapshotted the OLD pointer pre-rotation has fully drained
    /// its `insert` before the flush worker begins reading.
    active_mem: std.atomic.Value(*memtable.Memtable),
    /// Memtable that is currently being flushed by a background
    /// worker. `null` between flushes. Guarded by `engine.mu`.
    /// Owned by the engine: the flush worker frees it after the
    /// segment commits and clears this slot to `null`.
    ///
    /// After a failed flush the memtable stays here, readable, with
    /// `flush_failed` set, until a retry succeeds. While the slot is
    /// taken nothing else can be flushed, so no later checkpoint can
    /// pass its records.
    flushing_mem: ?*memtable.Memtable = null,
    /// LSN of the last WAL record whose points are in `flushing_mem`,
    /// taken at rotation. Guarded by `engine.mu`.
    flushing_lsn: u64 = 0,
    /// `flushing_mem` holds a memtable whose flush failed and no worker
    /// is scheduled for it. Guarded by `engine.mu`.
    flush_failed: bool = false,
    /// Value of `flushes_completed` after the most recent failed flush.
    last_failed_flush: u64 = 0,
    /// Shared by an append from its WAL record until its memtable
    /// insert, exclusive for a rotation: the records up to the LSN read
    /// at rotation are exactly those in the rotated memtable. Taken after
    /// `mu`; never take `mu` while holding it.
    append_gate: std.Io.RwLock = .init,
    /// Taken shared by whatever publishes a manifest, trims the WAL or
    /// deletes segment files, and exclusively by `holdFiles`. Taken before
    /// `query_files` and `mu`.
    files_gate: std.Io.RwLock = .init,
    /// One lock per memtable shard, held from the WAL record of an append
    /// to its insert: a series has its points in memory in the order of
    /// their records, so a replay finds the same newest value. Taken after
    /// `append_gate`.
    append_order: [memtable.NUM_SHARDS]std.Io.Mutex = @splat(.init),
    pool: *thread_pool.ThreadPool,
    /// Heap-allocated multi-threaded IO context owned by this engine
    /// when the caller did NOT supply one in `EngineConfig.io`. Heap-
    /// allocated (rather than inline) so the `Io` handle below carries
    /// a stable `userdata` pointer that does not move when the Engine
    /// value is returned from `init` and copied into the caller's slot.
    /// Constructed with default options (async_limit = cpu_count - 1,
    /// concurrent_limit = unlimited); torn down by `deinit` AFTER the
    /// background workers (syncer + flushers + compactors waited on
    /// `done_cv`) have drained. Null when the caller supplied a
    /// borrowed `Io` via the config — in that mode the caller owns
    /// the underlying `Threaded`. Closes P-IO-004.
    threaded: ?*std.Io.Threaded = null,
    /// Active IO handle used by every engine method on the storage
    /// hot paths (append, query, flush, compaction, sync). Points
    /// into `self.threaded` when the engine owns the context, or
    /// into the caller-supplied context when borrowed. Replaces the
    /// previous per-call `std.Io.Threaded.global_single_threaded.io()`
    /// fetches across this file. Closes P-IO-004.
    io: std.Io,
    compaction_running: bool = false,
    /// Segments with a block that cannot be decoded. They stay in the
    /// manifest and compaction leaves them out until the next open.
    /// Guarded by `mu`.
    unreadable_segments: std.AutoHashMapUnmanaged(u64, void) = .empty,
    /// Segments the last compactions could not read. Guarded by `mu`.
    failing_segments: std.ArrayListUnmanaged(Failing) = .empty,
    /// Source level the in-flight background compaction worker should
    /// compact (P-COMP-002). Set under `engine.mu` by
    /// `triggerCompaction` BEFORE submitting the worker; read by the
    /// worker on entry. Valid values are 0 (L0->L1) and 1 (L1->L2).
    /// The single-binary `compaction_running` flag still gates the
    /// worker submission so only one compaction runs at a time across
    /// any tier.
    pending_compaction_level: u8 = 0,
    /// Number of flush worker invocations that have entered
    /// `flushWorker` and not yet returned. Distinct from
    /// `flushing_mem` — that slot is cleared inside the lock as
    /// soon as the manifest commit publishes the segment, but the
    /// worker MAY still be running post-publish I/O outside the
    /// lock (P-LOCK-003 WAL truncate, `triggerCompaction`). Used by
    /// `deinit` to wait for the worker to fully exit before
    /// tearing down `self.wal` / `self.man`.
    ///
    /// Concurrency: incremented at the top of `flushWorker` under
    /// `self.mu`, decremented at the bottom of `flushWorker` under
    /// `self.mu`, broadcast on `done_cv` so `deinit` wakes when it
    /// drains to zero.
    flush_workers_active: u32 = 0,
    /// Most recent error observed by a background flush or compaction
    /// worker. Cleared by `lastBackgroundError`. Workers set this under
    /// `mu` so concurrent reads always observe a consistent value;
    /// callers use `lastBackgroundError` to drain it.
    last_background_error: ?anyerror = null,
    /// Monotonically increasing counter tracking the number of
    /// flushes that have COMPLETED (success or failure).
    /// `flush()` snapshots `flushes_completed` plus the number of
    /// flushes it has either submitted or is waiting on, then waits
    /// until the counter reaches that target. This avoids the bug
    /// where flush() returned after "some" flush completed rather
    /// than "the flush I scheduled" (Q-REL-010).
    flushes_completed: u64 = 0,
    /// (Vestigial) — superseded by per-call allocation under
    /// P-LOCK-005. The previous P-MEM-003 design reused a single
    /// engine-owned scratch buffer to avoid the per-call allocation,
    /// but the single-owner contract required `engine.mu` and that
    /// contention is exactly what blocked concurrent writer scaling.
    /// Kept as an unused field (no allocation) so external bench
    /// reflection (e.g. the P-MEM-003 regression test that read
    /// `append_payload_buf.capacity`) compiles unchanged; the field
    /// reports capacity == 0 forever.
    append_payload_buf: std.ArrayListUnmanaged(u8) = .empty,

    /// Background WAL syncer thread (P-IO-002). `null` when
    /// `durability_mode == .per_call` (no background work needed) or
    /// before `startBackgroundSyncer` has been called. The thread
    /// polls `syncer_shutdown_event` via `waitTimeout`
    /// every `wal_sync_interval_ms` and issues `wal.sync()` between
    /// timeouts until shutdown is requested.
    syncer_thread: ?std.Thread = null,

    /// Event used both as the shutdown signal and the early-wake
    /// primitive for the syncer thread. `set` from `deinit` causes
    /// the syncer's `waitTimeout` to return immediately, after which
    /// it exits cleanly. The event is single-shot — once `set`, it
    /// stays set, which is exactly the shutdown semantic we want.
    syncer_shutdown_event: std.Io.Event = .unset,

    /// Bounded LRU cache of open SegmentReader handles (P-IO-001 /
    /// P-MEM-006). Initialised lazily in `queryPoints` so engines
    /// that never query don't pay for an unused HashMap allocation.
    /// Cleared on `deinit`; entries invalidated on compaction.
    reader_cache: SegmentReaderCache,

    /// Per-series highest timestamp ever observed by `appendPoints`
    /// (GAP-0010 strict-mode tracker). Only populated when
    /// `config.allow_cross_segment_ooo == false`; permissive mode
    /// skips the hashmap entirely to avoid the per-call lookup cost.
    /// Bounded by the number of distinct series the engine has
    /// touched in the current process — same growth shape as the
    /// memtable's series map.
    ///
    /// Concurrency: guarded by `watermarks_mu`, the innermost lock. The
    /// entry of a series changes only under its `append_order`, so that the
    /// check, the WAL append and the update of one call belong together.
    series_watermarks: std.AutoHashMapUnmanaged(types.SeriesId, i64) = .{},
    watermarks_mu: std.Io.Mutex = .init,

    /// Engine-wide latency / throughput counters. Each field is a
    /// `std.atomic.Value(u64)` updated lock-free by every hot path
    /// (append, query, flush, compaction). Reads (`stats()`) snapshot
    /// the full struct via `.load(.acquire)` on each field; writes use
    /// `.fetchAdd(value, .release)`. Closes P-OBS-001; the lock-free
    /// storage closes the counter-update slice of the partial
    /// P-LOCK-005 work.
    counters: EngineCounters = .{},

    /// Open (or create) an engine over `config.data_dir`.
    ///
    /// On open, the engine loads the manifest (if present), opens the
    /// WAL, and replays any WAL records past the last manifest checkpoint
    /// into the in-memory memtable. The supplied `pool` is borrowed for
    /// the lifetime of the engine (background flush and compaction tasks
    /// are submitted to it); the caller retains ownership and must
    /// outlive the engine.
    ///
    /// Errors:
    /// - `error.FileNotFound` if `config.data_dir` does not exist or, when
    ///   `config.create_identity_if_missing == false`, when `ts.uuid` is
    ///   missing.
    /// - `error.InvalidMagic`/`error.ChecksumMismatch` when no intact
    ///   manifest slot is left. With one intact slot the open succeeds and
    ///   `lastBackgroundError` and `StatsSnapshot.manifest_fallbacks` tell.
    /// - `error.ManifestMissing` for segment files without a manifest.
    /// - `error.OutOfMemory` on allocator failure.
    /// - Any I/O error from the underlying WAL or filesystem.
    ///
    /// Allocator lifetime: `allocator` must outlive the engine; it is
    /// used both for engine-owned state (manifest, memtable) and for
    /// transient buffers inside `appendPoints`.
    pub fn init(allocator: Allocator, config: EngineConfig, pool: *thread_pool.ThreadPool) !Engine {
        try validateDataDir(config.data_dir);

        // P-IO-004: construct (or borrow) the engine's IO context
        // BEFORE any I/O happens. The default path heap-allocates a
        // `std.Io.Threaded` with stdlib defaults
        // (async_limit = cpu_count - 1, concurrent_limit = unlimited),
        // which lets reads, fsyncs, and compactions overlap on a real
        // thread pool. The previous behaviour fetched
        // `global_single_threaded.io()` per call — a singleton with
        // both limits set to `.nothing`, serialising every storage
        // I/O onto one async slot. Heap allocation (rather than an
        // inline field) keeps the `Io.userdata` pointer stable across
        // the value-return from `init` into the caller's slot.
        var owned_threaded: ?*std.Io.Threaded = null;
        const io: std.Io = blk: {
            if (config.io) |caller_io| break :blk caller_io;
            const t = try allocator.create(std.Io.Threaded);
            errdefer allocator.destroy(t);
            t.* = std.Io.Threaded.init(allocator, .{});
            owned_threaded = t;
            break :blk t.io();
        };
        errdefer if (owned_threaded) |t| {
            t.deinit();
            allocator.destroy(t);
        };

        // GAP-0001 (manifest TDE): thread the operator-supplied key
        // into the manifest so on-disk slots are wrapped with the
        // TSMNF002 envelope. Plaintext mode (key == null) is
        // unchanged.
        var man = try manifest.Manifest.initWithEncryption(
            allocator,
            config.data_dir,
            config.encryption_key,
        );
        errdefer man.deinit();

        const wal_dir = try std.Io.Dir.cwd().openDir(io, config.data_dir, .{ .iterate = true });
        errdefer wal_dir.close(io);

        if (man.is_new) man.ts_uuid = try newIdentity(io, wal_dir);

        // An id names one segment for good: a file the manifest does not
        // list may hold points that the lost slot listed.
        const on_disk = try scanSegmentFiles(io, wal_dir);
        man.next_segment_id = @max(man.next_segment_id, on_disk.highest_id +| 1);
        // Segments without a manifest are left by a stop during the first
        // flush, and then every record is still in the WAL.
        const interrupted_first_flush = man.is_new and on_disk.has_files;
        if (interrupted_first_flush) {
            for ([_][]const u8{ wal_manager.WAL_FILE, wal_manager.TS_IDENTITY_FILE }) |name| {
                wal_dir.access(io, name, .{}) catch |err| switch (err) {
                    error.FileNotFound => return error.ManifestMissing,
                    else => return err,
                };
            }
        }
        if (man.fallback_error) |err| {
            log.warn(
                "a manifest slot in '{s}' is damaged ({s}); using the other one with counter {d}, checkpoint LSN {d} and {d} segment(s). Segment files it does not list are kept",
                .{ config.data_dir, @errorName(err), man.counter, man.last_checkpoint_lsn, man.segments.items.len },
            );
        }

        // P-OBS-001: track integrity failures encountered during
        // segment verification so we can surface them in the first
        // stats() snapshot.
        var integrity_failures: u64 = 0;

        // Verify the on-disk segments referenced by the manifest before
        // we accept any traffic. In `fail_closed` mode any missing or
        // corrupt segment aborts the open; in `salvage` mode the
        // segment is silently dropped from the in-memory manifest so
        // the engine can come up. Closes GAP-0006.
        try verifySegments(allocator, io, &man, config.data_dir, config.wal_recovery, &integrity_failures);

        // P-LOCK-001 / P-LOCK-003 manifest COW: publish the initial
        // immutable snapshot AFTER verifySegments has finalised the
        // accepted segment set. From this point on, queryPoints can
        // observe the segment list via `man.snapshot()` without
        // holding engine.mu — concurrent writers stage new snapshots
        // and publish them atomically.
        try man.publishInitialSnapshot();

        // SONNY-6623: the engine owns `wal_dir` (the wal library only
        // borrows it); `deinit` closes it after `wal.deinit`. errdefer
        // order is LIFO, so on a later failure `wal.deinit` runs first.
        var wal = try wal_manager.WalManager.init(allocator, wal_dir, man.ts_uuid, man.last_checkpoint_lsn, .{
            .create_identity_if_missing = config.create_identity_if_missing,
            // Closes SEC-006 / partial GAP-0001 (WAL portion only).
            // The wal library handles AES-256-GCM framing; we just
            // thread the operator-provided key through. When null
            // the WAL stays plaintext, matching pre-D-9 behaviour.
            .encryption_key = config.encryption_key,
            // SONNY-6615: `.salvage` also accepts point-in-time recovery
            // up to a corrupt mid-log record; `.fail_closed` refuses.
            .salvage_corrupt_records = config.wal_recovery == .salvage,
        });
        errdefer wal.deinit();
        if (interrupted_first_flush and (try wal.firstLsn()) != 1) return error.ManifestMissing;

        // ENT-002 / ENT-005: pre-size the memtable's per-shard
        // AutoHashMaps and the per-series ArrayLists so the steady-state
        // ingest path does not pay the first-touch hashmap/array
        // growth allocation. The expected_series default comes from
        // `limits.DEFAULT_EXPECTED_SERIES`; the per-series hint is
        // `max_memtable_points / expected_series` floored at 64 to
        // keep wide-cardinality workloads sane.
        //
        // P-LOCK-005: the memtable is heap-allocated so rotation can
        // swap pointers atomically while the previous memtable
        // outlives any in-flight writer that snapshotted it before
        // the swap.
        const mem = try allocator.create(memtable.Memtable);
        errdefer allocator.destroy(mem);
        mem.* = try memtable.Memtable.initCapacity(
            allocator,
            config.max_memtable_points,
            limits.DEFAULT_EXPECTED_SERIES,
            computePointsPerSeriesHint(config.max_memtable_points, limits.DEFAULT_EXPECTED_SERIES),
        );
        errdefer mem.deinit();

        // P-OBS-001: counter accumulates WAL drops during replay.
        var wal_drops: u64 = 0;

        // Replay WAL into the memtable. The default `fail_closed`
        // policy uses `forEachFromStrict`, which surfaces CRC32C
        // checksum mismatches and deserialisation errors instead of
        // silently dropping records (previous behaviour, tracked
        // under GAP-0005 / SEC-002 / SEC-003 / Q-REL-001). Operators
        // who explicitly accept lossy recovery can opt in with
        // `wal_recovery = .salvage`.
        try replayWalIntoMemtable(allocator, &wal, mem, man.last_checkpoint_lsn + 1, config.wal_recovery, &wal_drops);

        // graph-storage 2291ecc parity: state recovery derives must
        // come from the replayed WAL tail, not just checkpoint-era
        // manifest metadata. The strict-OoO watermark previously
        // seeded lazily from `man.segments[].max_ts` alone, so a
        // crash-recovered point sitting only in the memtable was
        // invisible to it and strict mode silently accepted
        // timestamps it rejected before the crash. Seed every
        // replayed series here with
        // max(segment-global max_ts, replayed per-series max ts) —
        // the same conservative segment seed seedWatermarkLocked uses,
        // widened by what the WAL tail actually contained.
        //
        // Single-threaded: init has not published the engine yet, so
        // the shard maps are safe to walk without their mutexes.
        var seeded_watermarks: std.AutoHashMapUnmanaged(types.SeriesId, i64) = .{};
        errdefer seeded_watermarks.deinit(allocator);
        if (!config.allow_cross_segment_ooo) {
            var seg_max: i64 = std.math.minInt(i64);
            for (man.segments.items) |seg| {
                if (seg.max_ts > seg_max) seg_max = seg.max_ts;
            }
            for (&mem.shards) |*shard| {
                var it = shard.series.iterator();
                while (it.next()) |entry| {
                    var series_max: i64 = seg_max;
                    for (entry.value_ptr.points.items) |pt| {
                        if (pt.ts > series_max) series_max = pt.ts;
                    }
                    try seeded_watermarks.put(allocator, entry.key_ptr.*, series_max);
                }
            }
        }

        return Engine{
            .allocator = allocator,
            .config = config,
            .wal = wal,
            .man = man,
            .active_mem = std.atomic.Value(*memtable.Memtable).init(mem),
            .pool = pool,
            .threaded = owned_threaded,
            .io = io,
            .reader_cache = SegmentReaderCache.init(allocator, DEFAULT_SEGMENT_READER_CACHE_CAPACITY),
            .series_watermarks = seeded_watermarks,
            .last_background_error = man.fallback_error,
            .counters = .{
                .wal_records_dropped = .init(wal_drops),
                .segment_integrity_failures = .init(integrity_failures),
                .manifest_fallbacks = .init(@intFromBool(man.fallback_error != null)),
            },
        };
    }

    /// Spawn the background WAL syncer if `durability_mode == .batch`.
    /// Called by the engine builder right after `Engine.init` returns.
    /// MUST be called only ONCE per engine instance; the receiver is
    /// `*Engine` so the spawned thread can capture a stable pointer.
    ///
    /// Why this is a separate function rather than running inside
    /// `init`: spawning a thread that captures `*Engine` requires the
    /// engine to live at a stable address — i.e. the caller must
    /// already have moved the result of `init` into its final home.
    /// We expose a separate `startBackgroundSyncer` so the caller can
    /// say "now the engine is at its final address, start workers".
    /// The CLI / examples wire this in their `Engine.openAt` helpers.
    ///
    /// Closes the operator-facing slice of P-IO-002.
    pub fn startBackgroundSyncer(self: *Engine) !void {
        if (self.config.durability_mode != .batch) return;
        if (self.syncer_thread != null) return; // idempotent
        self.syncer_thread = try std.Thread.spawn(.{}, syncerLoop, .{self});
    }

    /// Body of the background WAL syncer thread. Sleeps for
    /// `config.wal_sync_interval_ms`, syncs the WAL, repeats until
    /// `syncer_shutdown_event` is set by `deinit`.
    fn syncerLoop(self: *Engine) void {
        const io = self.io;
        const interval_ns: u64 = @as(u64, self.config.wal_sync_interval_ms) * std.time.ns_per_ms;
        while (true) {
            // Wait up to interval_ns for the shutdown event. On
            // timeout we fall through to a sync. On set (shutdown)
            // we return immediately. Cancelable errors are swallowed
            // — the syncer is a fire-and-forget loop.
            const wait_result = self.syncer_shutdown_event.waitTimeout(
                io,
                .{ .duration = .{
                    .raw = .{ .nanoseconds = @intCast(interval_ns) },
                    .clock = .awake,
                } },
            );
            if (wait_result) |_| {
                // Event set: shutdown requested.
                return;
            } else |err| switch (err) {
                error.Timeout => {}, // expected — fall through to sync
                else => return, // cancelled — bail out
            }

            // Take the engine lock briefly and issue the sync.
            // `wal.sync()` is the cost we are amortising across all
            // the appends that happened since the last interval.
            self.mu.lockUncancelable(io);
            self.wal.sync() catch |err| {
                self.recordBackgroundErrorLocked(.flush, err);
            };
            self.mu.unlock(io);
        }
    }

    /// The identity for a store without a manifest: the one in `ts.uuid`
    /// if an earlier open wrote it, or a random one. It ends up in every
    /// manifest and, in an encrypted store, binds the segments to it.
    /// (Stores created before 0.2.28 have an identity of zeros.)
    fn newIdentity(io: std.Io, dir: std.Io.Dir) ![16]u8 {
        var id: [16]u8 = undefined;
        if (dir.openFile(io, wal_manager.TS_IDENTITY_FILE, .{})) |file| {
            defer file.close(io);
            if (try file.readPositionalAll(io, &id, 0) == id.len) return id;
        } else |err| if (err != error.FileNotFound) return err;
        try crypto_backend.Csprng.bytes(&id);
        return id;
    }

    const SegmentFiles = struct { highest_id: u64 = 0, has_files: bool = false };

    /// Highest id among the names `<id>.tsseg` in the data directory, and
    /// whether any of them is a file.
    fn scanSegmentFiles(io: std.Io, dir: std.Io.Dir) !SegmentFiles {
        var found: SegmentFiles = .{};
        var it = dir.iterate();
        while (try it.next(io)) |entry| {
            const stem = std.mem.cutSuffix(u8, entry.name, ".tsseg") orelse continue;
            const id = std.fmt.parseInt(u64, stem, 10) catch continue;
            found.highest_id = @max(found.highest_id, id);
            if (entry.kind != .directory) found.has_files = true;
        }
        return found;
    }

    /// Iterate every segment referenced by `man` and prove that the
    /// underlying file exists, starts with `SEGMENT_MAGIC`, and is at
    /// least one block-header long. The block header sanity check
    /// catches the case where the magic was written but the writer
    /// died before the first block landed.
    ///
    /// In `fail_closed` mode any failure aborts the open. In
    /// `salvage` mode a missing or damaged segment is removed from the
    /// in-memory manifest (no on-disk change) so the engine can come
    /// up; this is documented as a recovery escape hatch. Any other
    /// error aborts the open there too: the next save would make the
    /// removal of a good segment permanent.
    fn verifySegments(
        allocator: Allocator,
        io: std.Io,
        man: *manifest.Manifest,
        data_dir: []const u8,
        policy: WalRecoveryPolicy,
        integrity_counter: ?*u64,
    ) !void {
        var kept = std.ArrayListUnmanaged(manifest.SegmentMeta).empty;
        defer kept.deinit(allocator);
        try kept.ensureTotalCapacity(allocator, man.segments.items.len);

        for (man.segments.items) |seg| {
            const path = try segment.segmentPath(allocator, data_dir, seg.id);
            defer allocator.free(path);

            const verify_result = verifyOneSegment(io, path);
            if (verify_result) |_| {
                kept.appendAssumeCapacity(seg);
                continue;
            } else |err| {
                if (integrity_counter) |c| c.* += 1;
                switch (policy) {
                    .fail_closed => return err,
                    .salvage => switch (err) {
                        // Drop the bad segment but keep going. We
                        // do NOT touch the on-disk manifest here —
                        // the next legitimate save() will rewrite it.
                        error.SegmentFileMissing, error.SegmentCorrupted => {
                            log.warn("segment {d} is dropped from the manifest ({s})", .{ seg.id, @errorName(err) });
                            continue;
                        },
                        // Says nothing about the segment.
                        else => return err,
                    },
                }
            }
        }

        // Replace the in-memory segment list with the verified subset.
        // Only matters in salvage mode (in fail_closed we would have
        // returned above); harmless otherwise (kept == segments).
        if (policy == .salvage and kept.items.len != man.segments.items.len) {
            man.segments.deinit(allocator);
            man.segments = .empty;
            try man.segments.appendSlice(allocator, kept.items);
        }
    }

    /// Verify a single segment file. Returns
    /// `error.SegmentFileMissing` if the file does not exist,
    /// `error.SegmentCorrupted` if the magic bytes are wrong or the
    /// file is too short to even hold one block header. Accepts
    /// every magic `segment.segmentFormat` knows — distinguishing
    /// between them is done by the reader on open, not by the
    /// integrity check.
    fn verifyOneSegment(io: std.Io, path: []const u8) !void {
        const file = std.Io.Dir.cwd().openFile(io, path, .{}) catch |err| {
            return switch (err) {
                error.FileNotFound => error.SegmentFileMissing,
                else => err,
            };
        };
        defer file.close(io);

        const file_len = try file.length(io);
        if (file_len < segment.SEGMENT_MAGIC.len + segment.BlockHeader.encoded_size) {
            return error.SegmentCorrupted;
        }

        var magic_buf: [segment.SEGMENT_MAGIC.len]u8 = undefined;
        const read_len = try file.readPositionalAll(io, &magic_buf, 0);
        if (read_len != segment.SEGMENT_MAGIC.len) return error.SegmentCorrupted;
        if (segment.segmentFormat(&magic_buf) == null) return error.SegmentCorrupted;
    }

    /// Reject `data_dir` values that are empty or contain a `..`
    /// component. We refuse `..` substrings outright rather than try to
    /// canonicalise the path — the engine has no reliable way to know
    /// what "safe" means in the caller's environment, so the safest
    /// behaviour is to fail fast and force the caller to pass a clean,
    /// pre-resolved path. Absolute paths are preferred but not
    /// required (test helpers like `std.testing.tmpDir` produce
    /// relative paths under the cwd).
    ///
    /// Exposed for unit tests; production code reaches it via `init`.
    pub fn validateDataDir(data_dir: []const u8) !void {
        if (data_dir.len == 0) return error.InvalidDataDir;
        if (std.mem.indexOf(u8, data_dir, "..") != null) return error.PathTraversal;
    }

    /// Stream the WAL forward from `start_lsn` into `mem` according
    /// to `policy`. In `fail_closed` mode, any error encountered while
    /// iterating the WAL bubbles up (including `error.InvalidFormat`
    /// for deserialisation failures and `error.ChecksumMismatch` for
    /// CRC32C mismatches). In `salvage` mode the lossy `readFrom`
    /// path is used and bad records are dropped silently — the
    /// operator opts in to this with eyes open.
    fn replayWalIntoMemtable(
        allocator: Allocator,
        wal: *wal_manager.WalManager,
        mem: *memtable.Memtable,
        start_lsn: u64,
        policy: WalRecoveryPolicy,
        dropped_counter: ?*u64,
    ) !void {
        switch (policy) {
            .fail_closed => {
                const ReplayCtx = struct {
                    allocator: Allocator,
                    mem: *memtable.Memtable,

                    fn apply(self: @This(), rec: *const wal_record.WalRecord) anyerror!void {
                        try applyWalRecord(self.allocator, self.mem, rec);
                    }
                };
                var failure: ?wal_manager.ReplayFailure = null;
                wal.forEachFromStrict(
                    start_lsn,
                    allocator,
                    &failure,
                    ReplayCtx{ .allocator = allocator, .mem = mem },
                    ReplayCtx.apply,
                ) catch |err| return err;
            },
            .salvage => {
                const records = try wal.readFrom(start_lsn, allocator);
                defer {
                    for (records) |*r| r.deinit(allocator);
                    allocator.free(records);
                }
                for (records) |*r| {
                    applyWalRecord(allocator, mem, r) catch |err| switch (err) {
                        error.InvalidFormat => if (dropped_counter) |c| {
                            c.* += 1;
                        },
                        else => return err,
                    };
                }
            },
        }
    }

    /// Apply a single decoded WAL record to the memtable. Only
    /// `append_points` records are replayed — other record types are
    /// metadata-only and have already taken effect by the time the
    /// manifest reaches a consistent state. A malformed payload
    /// (truncated header or non-16-byte point stride) is
    /// `error.InvalidFormat`: it fails a strict replay, and a lossy one
    /// counts the record in `wal_records_dropped` (P-OBS-001).
    fn applyWalRecord(
        allocator: Allocator,
        mem: *memtable.Memtable,
        rec: *const wal_record.WalRecord,
    ) !void {
        if (rec.record_type != .append_points) return;
        if (rec.payload.len < 16 or (rec.payload.len - 16) % 16 != 0) return error.InvalidFormat;

        const series_id = std.mem.readInt(u128, rec.payload[0..16], .little);
        const num_points = (rec.payload.len - 16) / 16;
        var points = try allocator.alloc(types.Point, num_points);
        defer allocator.free(points);

        var pos: usize = 16;
        for (0..num_points) |i| {
            points[i] = .{
                .ts = std.mem.readInt(i64, rec.payload[pos..][0..8], .little),
                .value = std.mem.readInt(i64, rec.payload[pos + 8 ..][0..8], .little),
            };
            pos += 16;
        }

        try mem.insert(series_id, points);
    }

    /// Tear down the engine and release its resources.
    ///
    /// Blocks until any in-flight background flush or compaction task
    /// has finished, then closes the WAL, manifest, and memtable.
    /// Callers must ensure no other engine methods are in flight on
    /// other threads before invoking `deinit` (it is not safe to call
    /// concurrently with `appendPoints`, `flush`, `queryPoints`, or
    /// `sync`).
    ///
    /// Does not flush the active memtable to disk — that is the
    /// caller's responsibility via `flush()` or `sync()`. Data only
    /// present in the active memtable will be recovered from the WAL
    /// on the next open. As a final durability barrier, `deinit`
    /// issues a best-effort WAL fsync so `.batch`-mode records
    /// appended since the last syncer tick survive a power failure
    /// after a clean close.
    pub fn deinit(self: *Engine) void {
        // P-IO-004: use the engine-owned (or caller-borrowed) IO
        // handle for every internal mutex / condition variable touch
        // in this function. `self.io` is valid until the explicit
        // `Threaded.deinit` call below — after that we MUST NOT
        // dispatch any more I/O against it.
        const io = self.io;

        // Stop the background WAL syncer FIRST so it cannot try to
        // touch the WAL after we tear it down. The syncer takes
        // `self.mu` internally for the sync call, so signal it via
        // its own shutdown event before taking the engine lock.
        if (self.syncer_thread) |t| {
            self.syncer_shutdown_event.set(io);
            t.join();
            self.syncer_thread = null;
        }

        self.mu.lockUncancelable(io);

        // Wait for all background tasks to finish. Park on the condition
        // variable so we burn no CPU; workers broadcast it as they
        // clear `flushing_mem` / `compaction_running` /
        // `flush_workers_active`.
        //
        // `flush_workers_active` matters here because P-LOCK-003
        // moves the WAL truncate fsync OUTSIDE the engine lock —
        // `flushing_mem` is cleared as soon as the manifest commit
        // publishes the new segment, but the worker is still
        // running post-publish I/O (the truncate + the compaction
        // trigger) after that point. Waiting on
        // `flush_workers_active == 0` ensures the worker has fully
        // exited before we tear down `self.wal` / `self.man`.
        // A memtable kept after a failed flush has no worker to wait for;
        // its records are still in the WAL.
        while ((self.flushing_mem != null and !self.flush_failed) or self.compaction_running or self.flush_workers_active > 0) {
            self.waitWorkersLocked(io);
        }
        // The pool completes the groups after the workers have returned.
        self.flush_group.wait();
        self.compaction_group.wait();

        // graph-storage close-durability parity (0a0f9f0/557a62d
        // cluster): a clean close must leave the WAL tail durable.
        // In `.batch` mode records appended since the last syncer
        // tick are sitting in the OS page cache; without this fsync
        // a power failure right after a "clean" close silently
        // drops them. Best-effort by design: teardown must not
        // fail, and an fsync error here leaves exactly the
        // pre-existing exposure. WalManager.sync takes its own
        // internal mutex — safe under engine.mu.
        self.wal.sync() catch {};

        // SONNY-6623: `init` opened `data_dir` for the WAL and the wal
        // library only borrows it. Close it after `wal.deinit`, which
        // still writes the checkpoint sidecar through it.
        const wal_dir = self.wal.inner.dir;
        self.wal.deinit();
        wal_dir.close(io);
        self.man.deinit();
        // P-LOCK-005: heap-allocated active memtable. Tear down the
        // value AND free the allocation. The flushing slot should
        // have been drained by the loop above; defensively free it
        // too if a worker left it behind on error.
        {
            const am = self.active_mem.load(.acquire);
            am.deinit();
            self.allocator.destroy(am);
        }
        if (self.flushing_mem) |fm| {
            fm.deinit();
            self.allocator.destroy(fm);
            self.flushing_mem = null;
        }
        self.append_payload_buf.deinit(self.allocator);
        self.series_watermarks.deinit(self.allocator);
        self.unreadable_segments.deinit(self.allocator);
        self.failing_segments.deinit(self.allocator);
        self.reader_cache.deinit();

        // Release the engine lock BEFORE tearing down the threaded
        // IO context. `Threaded.deinit` joins its worker pool; we
        // must not hold a mutex across that join (defensive: no
        // engine-owned worker takes `engine.mu` today, but a future
        // hook that does would deadlock otherwise). The unlock uses
        // the same `io` we locked with — both reference the still-
        // live Threaded instance.
        self.mu.unlock(io);

        // P-IO-004: tear down the engine-owned threaded IO context
        // last. By this point the syncer thread has been joined
        // above, the condition-variable loop drained any in-flight
        // flush / compaction worker, and `self.io` will not be used
        // again by this function. Borrowed contexts (caller-supplied
        // via `EngineConfig.io`) are left untouched — the caller
        // owns their lifetime.
        if (self.threaded) |t| {
            t.deinit();
            self.allocator.destroy(t);
            self.threaded = null;
        }
    }

    /// Append a batch of points to the given series.
    ///
    /// The batch is first persisted to the WAL (CRC32C-checksummed,
    /// LSN-ordered) and then inserted into the in-memory memtable.
    /// When the memtable's point count crosses `config.max_memtable_points`,
    /// the engine rotates it into a flushing slot and submits a flush
    /// job to the thread pool; this call returns as soon as the rotation
    /// completes, without waiting for the segment to land on disk.
    ///
    /// Durability: data is durable on disk only after a successful call
    /// to `sync()` (or after `flush()` returns, which also fsyncs the
    /// new segment + manifest). A `try eng.appendPoints(...)` that
    /// returns without error guarantees the WAL has accepted the record
    /// in memory, **not** that it has been fsync'd; a crash before the
    /// next `sync()` may lose recent appends (they will be replayed
    /// from the WAL on the next open).
    ///
    /// Threading: callers may invoke this concurrently from multiple
    /// threads; the engine serialises WAL appends and memtable inserts
    /// under its internal lock. The call blocks while the engine waits
    /// for an in-flight flush to release the flushing slot under back-
    /// pressure (memtable already full and a flush is still in progress).
    ///
    /// Ownership: `points` is read-only; the engine copies the data
    /// into the memtable. Caller retains ownership of the slice.
    ///
    /// Errors:
    /// - `error.OutOfMemory` if the payload buffer or memtable cannot grow.
    /// - WAL I/O errors (disk full, permissions, fsync failures) bubble
    ///   up unchanged. `error.WalPoisoned` means that the log takes no
    ///   more records until it is opened again. Points accepted before stay
    ///   readable; `flush` writes them to a segment without the log, after
    ///   which `deinit` and `init` lose nothing.
    /// - `error.FlushFailed` when the memtable is full and the previous
    ///   one still cannot be flushed. Nothing was written; the call may be
    ///   retried, and each call retries the flush.
    /// - Thread-pool submission failure on a memtable rotation returns
    ///   the underlying error; the points are kept and the flush is
    ///   retried later.
    pub fn appendPoints(self: *Engine, series_id: types.SeriesId, points: []const types.Point) !void {
        if (points.len == 0) return;
        // CWE-770: cap attacker-influenced batch size before any
        // allocation. The transient payload buffer below is 16 bytes
        // per point; bounding the batch bounds the worst-case
        // allocation an external caller can force.
        if (points.len > limits.MAX_APPEND_BATCH_POINTS) return error.BatchTooLarge;

        // GAP-0002 / SEC-007: route through the pluggable authoriser
        // BEFORE any state mutation. The check runs without the
        // engine lock held (it may itself take locks, do I/O, or
        // consult a remote ACL — anything except call back into
        // this engine). A denied check leaves WAL, memtable, and
        // counters untouched.
        if (self.config.access_controller) |ac| {
            try ac.check(ac.ctx, .append, series_id);
        }

        // P-OBS-001: time the entire critical section. nowMonotonicNs
        // is ~30 ns on commodity hardware — negligible next to the
        // WAL fsync this call ultimately amortises into.
        const t_start = nowMonotonicNs();
        const io = self.io;

        // P-LOCK-005: take `engine.mu` ONLY for the strict-OoO check
        // (which touches the per-series watermark map). The default
        // permissive config skips this branch entirely and never
        // takes the engine lock on the write path.
        if (!self.config.allow_cross_segment_ooo) {
            self.mu.lockUncancelable(io);
            defer self.mu.unlock(io);
            try self.seedWatermarkLocked(series_id);
        }

        // P-LOCK-005: encode payload per-call. The previous
        // `append_payload_buf` reuse trick (P-MEM-003) required
        // `engine.mu` for single-owner access; that contention is
        // exactly what blocked concurrent writer scaling. The cost
        // here is one allocator round-trip per appendPoints (16 +
        // 16*N bytes) — measurably cheaper than the WAL fsync and
        // far cheaper than serialising all writers behind one lock.
        const payload_size = 16 + (points.len * 16);
        const payload = try self.allocator.alloc(u8, payload_size);
        defer self.allocator.free(payload);
        encodeAppendPointsPayload(payload, series_id, points);

        // Bounded memory: with a failed flush holding the flushing slot,
        // a full memtable refuses the append before anything is written.
        self.append_gate.lockSharedUncancelable(io);
        while (self.active_mem.load(.acquire).shouldFlush()) {
            self.append_gate.unlockShared(io);
            {
                self.mu.lockUncancelable(io);
                defer self.mu.unlock(io);
                try self.makeRoomLocked(io);
            }
            self.append_gate.lockSharedUncancelable(io);
        }

        {
            defer self.append_gate.unlockShared(io);
            try self.appendAndInsert(series_id, points, payload);
        }

        // Re-enter `engine.mu` briefly to potentially rotate the
        // memtable if it tripped the flush threshold.
        {
            self.mu.lockUncancelable(io);
            defer self.mu.unlock(io);
            try self.maybeTriggerFlushLocked(io);
        }

        // Counters are bumped only on a clean return; failed calls
        // do not pollute the latency average. Atomic counters
        // (P-LOCK-005) — no lock needed.
        _ = self.counters.append_count.fetchAdd(1, .release);
        _ = self.counters.append_points.fetchAdd(@intCast(points.len), .release);
        _ = self.counters.append_total_ns.fetchAdd(nowMonotonicNs() - t_start, .release);
    }

    /// Write the WAL record and insert its points into the active
    /// memtable. Caller MUST hold `append_gate` shared.
    fn appendAndInsert(
        self: *Engine,
        series_id: types.SeriesId,
        points: []const types.Point,
        payload: []const u8,
    ) !void {
        const order = &self.append_order[memtable.shardIndex(series_id)];
        order.lockUncancelable(self.io);
        defer order.unlock(self.io);
        if (!self.config.allow_cross_segment_ooo) try self.checkOutOfOrder(series_id, points);

        // WAL append: `WalManager` has its own internal mutex
        // (ENT-006) so concurrent calls serialise inside the WAL
        // layer without holding `engine.mu`.
        var rec = wal_record.WalRecord{
            .lsn = 0,
            .record_type = .append_points,
            .payload = payload,
            .checksum = 0,
        };
        _ = try self.wal.appendRecord(&rec);

        // P-IO-002: in per_call durability mode every append fsyncs
        // before returning. In batch mode the background syncer
        // covers durability on its own schedule.
        if (self.config.durability_mode == .per_call) {
            try self.wal.sync();
        }

        // P-LOCK-005: the gate keeps rotation out from the WAL append to
        // the insert. The pending-writers barrier stays as the flush
        // worker's own check that the memtable is quiescent.
        const target_mem = self.active_mem.load(.acquire);
        target_mem.beginAppend();
        defer target_mem.endAppend();
        try target_mem.insert(series_id, points);
        if (!self.config.allow_cross_segment_ooo) self.bumpWatermark(series_id, points);
    }

    /// Give `series_id` a watermark for `checkOutOfOrder` if it has none.
    /// Caller MUST hold `self.mu`.
    ///
    /// The watermark is the max of:
    ///   * the highest timestamp ever passed to `appendPoints` for
    ///     this series in this process, and
    ///   * the manifest's `max_ts` for the series across all sealed
    ///     segments (loaded lazily on first reference).
    ///
    /// In strict mode the engine refuses to widen the OoO window —
    /// every batch must be monotonically non-decreasing per series.
    /// The check costs one HashMap lookup per call regardless of
    /// `points.len`.
    fn seedWatermarkLocked(self: *Engine, series_id: types.SeriesId) !void {
        // Lazily seed the watermark from the manifest. The manifest
        // tracks per-segment min/max; we approximate the per-series
        // watermark with the global max across all segments since
        // per-series block-level metadata is not in the manifest
        // (that is tracked under P-ALGO-001 as future work). This
        // is correct but conservative — strict mode will reject
        // points that are technically valid for a different series
        // but predate a segment that does NOT contain this series.
        // Callers that need finer-grained tracking must enable the
        // permissive mode and rely on overlap-aware compaction.
        self.watermarks_mu.lockUncancelable(self.io);
        defer self.watermarks_mu.unlock(self.io);
        if (!self.series_watermarks.contains(series_id)) {
            var seeded: i64 = std.math.minInt(i64);
            for (self.man.segments.items) |seg| {
                if (seg.max_ts > seeded) seeded = seg.max_ts;
            }
            try self.series_watermarks.put(self.allocator, series_id, seeded);
        }
    }

    /// Strict-mode OoO check (GAP-0010). Verifies every point's timestamp
    /// is >= the per-series watermark. Caller MUST hold the series'
    /// `append_order`.
    fn checkOutOfOrder(self: *Engine, series_id: types.SeriesId, points: []const types.Point) !void {
        self.watermarks_mu.lockUncancelable(self.io);
        const wm = self.series_watermarks.get(series_id).?;
        self.watermarks_mu.unlock(self.io);
        for (points) |pt| {
            if (pt.ts < wm) return error.OutOfOrderTimestamp;
        }
    }

    /// Strict-mode watermark update (GAP-0010). Caller MUST hold the
    /// series' `append_order`.
    fn bumpWatermark(self: *Engine, series_id: types.SeriesId, points: []const types.Point) void {
        self.watermarks_mu.lockUncancelable(self.io);
        defer self.watermarks_mu.unlock(self.io);
        const watermark = self.series_watermarks.getPtr(series_id).?;
        for (points) |pt| watermark.* = @max(watermark.*, pt.ts);
    }

    /// Serialise `(series_id, points)` into `buf` (which must be
    /// pre-sized to `16 + 16*points.len` bytes). Layout matches
    /// `wal_record.WalRecord`:
    /// `series_id (u128 LE) || (i64 ts, i64 value)*`.
    ///
    /// P-LOCK-005: lock-free helper — each `appendPoints` call
    /// allocates its own payload buffer so multiple writers can
    /// encode in parallel. The previous engine-owned scratch buffer
    /// (P-MEM-003) was abandoned because the single-owner contract
    /// it relied on required `engine.mu`, defeating the per-shard
    /// memtable parallelism we wanted to expose.
    fn encodeAppendPointsPayload(
        buf: []u8,
        series_id: types.SeriesId,
        points: []const types.Point,
    ) void {
        std.mem.writeInt(u128, buf[0..16], series_id, .little);
        var pos: usize = 16;
        for (points) |pt| {
            std.mem.writeInt(i64, buf[pos..][0..8], pt.ts, .little);
            pos += 8;
            std.mem.writeInt(i64, buf[pos..][0..8], pt.value, .little);
            pos += 8;
        }
    }

    /// If the active memtable has tripped its flush threshold,
    /// rotate it into the flushing slot and submit a flush worker.
    /// Honours back-pressure: parks on `done_cv` when a previous
    /// flush is still in flight. When that flush failed, its retry is
    /// submitted instead and the active memtable stays: the caller's
    /// points are already accepted, `makeRoomLocked` refuses the next
    /// ones. Must be called with `self.mu` held.
    fn maybeTriggerFlushLocked(self: *Engine, io: std.Io) !void {
        while (self.active_mem.load(.acquire).shouldFlush()) {
            if (self.flushing_mem == null) return self.rotateLocked(io);
            if (self.flush_failed) return self.submitFlushLocked(io);
            self.waitWorkersLocked(io);
        }
    }

    /// Return once the active memtable accepts points. Fails with
    /// `error.FlushFailed` when that needs the retained memtable flushed
    /// and a retry fails. Must be called with `self.mu` held.
    fn makeRoomLocked(self: *Engine, io: std.Io) !void {
        while (self.active_mem.load(.acquire).shouldFlush()) {
            if (self.flushing_mem == null) {
                try self.rotateLocked(io);
            } else if (self.flush_failed) {
                try self.retryFlushLocked(io);
            } else {
                self.waitWorkersLocked(io);
            }
        }
    }

    /// Submit the flush of the retained memtable again and wait for it.
    /// Must be called with `self.mu` held and `flush_failed` set.
    fn retryFlushLocked(self: *Engine, io: std.Io) !void {
        try self.submitFlushLocked(io);
        try self.waitFlushLocked(io, self.flushes_completed + 1);
    }

    /// Wait until `flushes_completed` reaches `target`;
    /// `error.FlushFailed` when that flush or a later one failed. Another
    /// caller may already have submitted a retry, so `flush_failed` alone
    /// does not tell. Must be called with `self.mu` held.
    fn waitFlushLocked(self: *Engine, io: std.Io, target: u64) !void {
        // Using a counter rather than "while flushing_mem != null"
        // closes Q-REL-010: a concurrent caller's flush completing
        // before ours can no longer cause us to return prematurely.
        while (self.flushes_completed < target) {
            self.waitWorkersLocked(io);
        }
        if (self.last_failed_flush >= target) return error.FlushFailed;
    }

    /// Move the active memtable into the free flushing slot and submit
    /// its flush. Must be called with `self.mu` held.
    fn rotateLocked(self: *Engine, io: std.Io) !void {
        // ENT-002 / ENT-005 + P-LOCK-005: build a new pre-sized,
        // heap-allocated memtable BEFORE we touch state so a mid-
        // allocation OOM cannot leave the engine in a partially
        // rotated condition.
        const new_mem = try self.allocator.create(memtable.Memtable);
        {
            errdefer self.allocator.destroy(new_mem);
            new_mem.* = try memtable.Memtable.initCapacity(
                self.allocator,
                self.config.max_memtable_points,
                limits.DEFAULT_EXPECTED_SERIES,
                computePointsPerSeriesHint(self.config.max_memtable_points, limits.DEFAULT_EXPECTED_SERIES),
            );
        }

        {
            // No append is between its WAL record and its insert here.
            self.append_gate.lockUncancelable(io);
            defer self.append_gate.unlock(io);
            self.flushing_lsn = self.wal.currentLsn();
            self.flushing_mem = self.active_mem.load(.acquire);
            self.active_mem.store(new_mem, .release);
        }
        try self.submitFlushLocked(io);
    }

    /// Wait until a worker finishes something, or a while. Must be called
    /// with `self.mu` held; the caller checks its condition again.
    fn waitWorkersLocked(self: *Engine, io: std.Io) void {
        self.done_cv.waitUncancelable(io, &self.mu);
        self.reapCancelledLocked(io);
    }

    /// Note the workers that a shutdown of the pool cancelled: their group
    /// is complete, but they never started. A cancelled flush counts as a
    /// failed one, a cancelled compaction as not submitted.
    fn reapCancelledLocked(self: *Engine, io: std.Io) void {
        if (self.flush_queued and self.flush_group.pending.load(.acquire) == 0) {
            self.flush_queued = false;
            self.flush_failed = true;
            self.flushes_completed += 1;
            self.last_failed_flush = self.flushes_completed;
            self.recordBackgroundErrorLocked(.flush, error.TaskCancelled);
            self.done_cv.broadcast(io);
        }
        if (self.compaction_queued and self.compaction_group.pending.load(.acquire) == 0) {
            self.compaction_queued = false;
            self.compaction_running = false;
            self.done_cv.broadcast(io);
        }
    }

    /// Submit a worker for `flushing_mem`. On failure the memtable stays
    /// in the slot like after a failed flush. Must be called with
    /// `self.mu` held.
    fn submitFlushLocked(self: *Engine, io: std.Io) !void {
        self.flush_failed = false;
        self.flush_queued = true;
        _ = self.pool.submit(flushWorker, self, .{ .wait_group = &self.flush_group }) catch |err| {
            self.flush_queued = false;
            self.flush_failed = true;
            self.done_cv.broadcast(io);
            return err;
        };
    }

    fn flushWorker(ctx: *anyopaque, _: *thread_pool.TaskContext) void {
        var self = safety.castCtx(Engine, ctx);
        const io = self.io;

        // P-LOCK-003: count the worker as active across the entire
        // body (including the post-publish I/O that runs OUTSIDE
        // `engine.mu`). `deinit` parks on `flush_workers_active == 0`
        // so it never races with the trailing `wal.truncate` /
        // `triggerCompaction` calls that touch `self.wal` /
        // `self.man` after the lock has been released.
        self.mu.lockUncancelable(io);
        self.flush_queued = false;
        self.flush_workers_active += 1;
        self.mu.unlock(io);

        const t_start = nowMonotonicNs();
        self.flushInternal() catch |err| {
            self.mu.lockUncancelable(io);
            // Keep the memtable: its points stay readable, its records stay
            // past the checkpoint, and the next flush retries it.
            self.flush_failed = true;
            // A failed flush still counts as a completed scheduling
            // round so flush() callers are not stuck waiting forever
            // for a flush that errored out. Counter likewise bumps —
            // operators want to see failed flushes in the rate too.
            self.flushes_completed += 1;
            self.last_failed_flush = self.flushes_completed;
            _ = self.counters.flush_count.fetchAdd(1, .release);
            _ = self.counters.flush_total_ns.fetchAdd(nowMonotonicNs() - t_start, .release);
            self.recordBackgroundErrorLocked(.flush, err);
            self.done_cv.broadcast(io);
            self.mu.unlock(io);
        };

        self.mu.lockUncancelable(io);
        self.flush_workers_active -= 1;
        self.done_cv.broadcast(io);
        self.mu.unlock(io);
    }

    /// Store `err` as the engine's most recent background-worker
    /// failure and dispatch it to `error_callback` (if configured).
    /// Caller MUST hold `self.mu`. The callback runs under the lock
    /// — callers MUST NOT re-enter the engine from the callback.
    ///
    /// Side effect: integrity-class errors (segment file missing,
    /// segment corrupted, block corrupted) bump
    /// `counters.segment_integrity_failures` so operators can spot a
    /// growing corruption rate without filtering on the error
    /// callback. Closes the metrics-counters slice of P-OBS-001.
    fn recordBackgroundErrorLocked(self: *Engine, phase: BgPhase, err: anyerror) void {
        self.last_background_error = err;
        switch (err) {
            error.SegmentFileMissing,
            error.SegmentCorrupted,
            error.BlockCorrupted,
            error.LegacyTimestampMismatch,
            error.InvalidMagic,
            error.InvalidFile,
            error.BlockTooLarge,
            error.EndOfStream,
            error.UnexpectedEOF,
            error.DecryptionFailed,
            error.UnexpectedPlaintextSegment,
            => {
                _ = self.counters.segment_integrity_failures.fetchAdd(1, .release);
            },
            else => {},
        }
        if (self.config.error_callback) |cb| {
            // The callback ctx may legitimately be null when the
            // caller has no per-instance state to thread through;
            // use a stable non-null sentinel so the callback's
            // `*anyopaque` parameter is well-defined either way.
            const ctx_ptr = self.config.error_callback_ctx orelse @as(*anyopaque, @ptrCast(self));
            cb(ctx_ptr, phase, err);
        }
    }

    /// Build the per-segment encryption context for `segment_id`,
    /// or null when no key is configured. The graph_uuid comes from
    /// the engine's manifest (same uuid that identifies the WAL
    /// stream and the data directory). Closes GAP-0001.
    fn segmentEncryptionContext(self: *Engine, segment_id: u64) ?segment.EncryptionContext {
        const key = self.config.encryption_key orelse return null;
        return .{
            .key = key,
            .graph_uuid = self.man.ts_uuid,
            .segment_id = segment_id,
        };
    }

    /// Allocate a `CompactionEncryption` matching the input segment
    /// list. Caller owns the returned slice and must free it. Closes
    /// GAP-0001 (compaction path).
    fn buildCompactionEncryption(
        self: *Engine,
        in_seg_ids: []const u64,
        out_seg_id: u64,
    ) !?compaction.CompactionEncryption {
        if (self.config.encryption_key == null) return null;
        const inputs = try self.allocator.alloc(?segment.EncryptionContext, in_seg_ids.len);
        for (in_seg_ids, 0..) |id, i| inputs[i] = self.segmentEncryptionContext(id);
        return .{
            .inputs = inputs,
            .output = self.segmentEncryptionContext(out_seg_id),
        };
    }

    /// Snapshot of the engine's observability counters (P-OBS-001).
    /// Each sub-counter is read with `.load(.acquire)`; the result is
    /// per-field consistent but NOT a single atomic read across the
    /// struct. In practice this matches the previous lock-based
    /// behaviour, which also returned a struct copy.
    ///
    /// Counter semantics are documented on `StatsSnapshot` itself.
    /// Returning a value type avoids any aliasing or post-snapshot
    /// mutation: callers can stash, diff, or transport the result.
    ///
    /// Threading: lock-free (P-LOCK-005 partial); safe to call
    /// concurrently with any other engine method including the hot
    /// `appendPoints` path.
    pub fn stats(self: *Engine) StatsSnapshot {
        return self.counters.snapshot();
    }

    /// Drain and return the most recent background-worker error
    /// recorded by a flush or compaction worker (or null if none).
    ///
    /// Reading clears the slot, so two successive calls to
    /// `lastBackgroundError` cannot return the same error — operators
    /// who want a persistent audit trail must wire `error_callback`.
    ///
    /// Threading: takes the engine's lock; safe to call concurrently
    /// with other engine methods.
    pub fn lastBackgroundError(self: *Engine) ?anyerror {
        const io = self.io;
        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);
        const err = self.last_background_error;
        self.last_background_error = null;
        return err;
    }

    /// Force any data in the active memtable to a new segment on disk,
    /// then block until that segment is durable.
    ///
    /// If the active memtable is empty this is a no-op. Otherwise, the
    /// memtable is rotated into the flushing slot, a flush job is
    /// submitted, and the call blocks until the segment has been
    /// written and the manifest has been fsynced (which is the
    /// durability barrier — see Q-REL-008 / P-IO-003). The WAL
    /// truncate that reclaims the now-redundant log space runs
    /// asynchronously AFTER the manifest commit (P-LOCK-003) and
    /// MAY still be in flight when `flush()` returns. This is
    /// crash-safe: the manifest is the source of truth for
    /// durability, so recovery after a crash between manifest
    /// commit and WAL truncate simply skips the now-stale records
    /// past `last_checkpoint_lsn`.
    ///
    /// Threading: safe to call concurrently with other engine methods,
    /// but the engine serialises flushes one at a time — overlapping
    /// `flush()` callers will queue up behind one another.
    ///
    /// Errors: `error.FlushFailed` when a segment or manifest could not
    /// be written (`lastBackgroundError` has the cause), or the
    /// thread-pool submission failure. The points stay readable and in the
    /// WAL, and the call may be retried.
    pub fn flush(self: *Engine) !void {
        const io = self.io;
        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);

        // Release the slot first: wait for a flush in flight, retry one
        // that failed. Then rotate whatever the active memtable holds and
        // wait for exactly that flush.
        while (self.flushing_mem != null) {
            if (self.flush_failed) {
                try self.retryFlushLocked(io);
            } else {
                self.waitWorkersLocked(io);
            }
        }
        if (self.active_mem.load(.acquire).point_count.load(.acquire) > 0) {
            const target = self.flushes_completed + 1;
            try self.rotateLocked(io);
            try self.waitFlushLocked(io, target);
        }
    }

    fn flushInternal(self: *Engine) !void {
        const io = self.io;
        var min_ts: i64 = std.math.maxInt(i64);
        var max_ts: i64 = std.math.minInt(i64);

        // P-OBS-001: time the entire flush worker body so the average
        // includes encode + write + fsync + manifest commit.
        const t_start = nowMonotonicNs();

        self.mu.lockUncancelable(io);
        const mem = self.flushing_mem orelse {
            self.mu.unlock(io);
            return;
        };
        // The checkpoint covers what this memtable holds, not what was
        // appended since the rotation.
        const checkpoint_lsn = self.flushing_lsn;
        self.mu.unlock(io);

        // P-LOCK-005 quiescence barrier: wait for any in-flight
        // `appendPoints` that snapshotted this memtable BEFORE the
        // rotation to finish its `insert`. After this point the
        // memtable is observed-quiescent — no new writer can target
        // it (the active pointer has already been swapped), and the
        // last pre-rotation writer has decremented `pending_writers`.
        mem.waitForQuiescence();

        if (mem.point_count.load(.acquire) == 0) {
            self.mu.lockUncancelable(io);
            mem.deinit();
            self.allocator.destroy(mem);
            self.flushing_mem = null;
            self.flushes_completed += 1;
            for (self.failing_segments.items) |*f| f.wait -|= 1;
            _ = self.counters.flush_count.fetchAdd(1, .release);
            _ = self.counters.flush_total_ns.fetchAdd(nowMonotonicNs() - t_start, .release);
            self.done_cv.broadcast(io);
            self.mu.unlock(io);
            return;
        }

        // Lazy-sort (P-ALGO-003): the memtable may contain per-series
        // entries whose `sorted` flag was flipped to false by an
        // out-of-order append. We sort once here, just before flush.
        mem.ensureAllSorted();

        // Compute [min_ts, max_ts] across every shard.
        const BoundsCtx = struct {
            min_ts: *i64,
            max_ts: *i64,

            fn visit(self_ctx: @This(), _: types.SeriesId, items: []const types.Point) anyerror!void {
                if (items.len == 0) return;
                const first_ts = items[0].ts;
                const last_ts = items[items.len - 1].ts;
                if (first_ts < self_ctx.min_ts.*) self_ctx.min_ts.* = first_ts;
                if (last_ts > self_ctx.max_ts.*) self_ctx.max_ts.* = last_ts;
            }
        };
        try mem.forEachSeries(BoundsCtx{ .min_ts = &min_ts, .max_ts = &max_ts }, BoundsCtx.visit);

        self.mu.lockUncancelable(io);
        const seg_id = self.man.getNextSegmentId();
        self.mu.unlock(io);

        const seg_name = try segment.segmentPath(self.allocator, self.config.data_dir, seg_id);
        defer self.allocator.free(seg_name);

        // Until there is a manifest, a segment is recognised as the rest of
        // an interrupted flush by the WAL, which must hold its points. If it
        // cannot be synced, the points still go to the segment.
        if (self.man.counter == 0) self.wal.sync() catch {};

        // A retry writes a new file. Once the publish has started the
        // manifest on disk may name this one, so it stays then.
        var publishing = false;
        errdefer if (!publishing) std.Io.Dir.cwd().deleteFile(io, seg_name) catch {};

        var writer = try segment.SegmentWriter.initWithEncryption(
            self.allocator,
            seg_name,
            self.segmentEncryptionContext(seg_id),
        );
        defer writer.deinit();

        // Emit the blocks of every (series_id, points) pair across every
        // shard, more than one when a series exceeds the block limit. `forEachSeries` holds the shard mutex during each
        // visit so the slice the writer reads is stable.
        // `points_written` counts exactly what lands in the segment
        // — it feeds the manifest's per-segment point_count.
        const WriteCtx = struct {
            writer: *segment.SegmentWriter,
            points_written: *u64,

            fn visit(self_ctx: @This(), id: types.SeriesId, items: []const types.Point) anyerror!void {
                var rest = items;
                while (rest.len > 0) {
                    const n = @min(rest.len, limits.MAX_POINTS_PER_BLOCK_ABSOLUTE);
                    try self_ctx.writer.writeBlock(id, rest[0..n]);
                    rest = rest[n..];
                }
                self_ctx.points_written.* += items.len;
            }
        };
        var flushed_points: u64 = 0;
        try mem.forEachSeries(WriteCtx{ .writer = &writer, .points_written = &flushed_points }, WriteCtx.visit);

        // Durability ordering: fsync the segment file BEFORE adding
        // it to the manifest. A crash between manifest commit and the
        // OS background flush would otherwise leave the manifest
        // referencing a segment whose blocks have not actually
        // landed on disk (Q-REL-008 / P-IO-003).
        try writer.sync();

        // P-LOCK-003 publish-side carve-off (closes the manifest fsync
        // stall): stage the new segment list locally while holding
        // `engine.mu`, then RELEASE `engine.mu` and publish via
        // `man.writeSlotAndPublish` -- which takes its own internal
        // `publish_mu` for the ping-pong slot write + fsync. Other
        // engine callers (queryPoints, appendPoints, triggerCompaction)
        // no longer wait for the manifest fsync; they only contend on
        // engine.mu for the brief stage-build window.
        //
        // The WAL truncate (and its own fsync) continues to run
        // OUTSIDE engine.mu via its internal mutex (ENT-006), so its
        // fsync also no longer holds the engine lock.
        //
        // Durability ordering: manifest MUST be durable BEFORE the
        // WAL is truncated. The previous code violated this -- it
        // called `wal.truncate` BEFORE `man.save`, so a crash
        // between the two would lose the records covered by the new
        // segment because the manifest on disk would still point at
        // the OLD last_checkpoint_lsn while the WAL had already
        // dropped them. With the truncate moved AFTER the publish
        // a crash between `writeSlotAndPublish` returning and
        // `wal.truncate` running merely leaves stale records in the
        // WAL past `last_checkpoint_lsn`; recovery starts from
        // `last_checkpoint_lsn + 1` and skips them, so no data is
        // lost. The next successful flush will reclaim the space.

        // Lock-free manifest publish. Holds `man.publish_mu`
        // internally to serialise against the compaction publish
        // path on the on-disk slot write + fsync. engine.mu is NOT
        // held during the fsync; writeSlotAndPublish briefly
        // reacquires engine.mu (via the *mu pointer we pass in) AT
        // THE END for the in-memory segment-list / counter swap so
        // engine readers of self.man.segments under engine.mu
        // observe an atomic transition. Flush advances the WAL
        // checkpoint, so new_checkpoint_lsn is non-null.
        const new_seg = manifest.SegmentMeta{
            .id = seg_id,
            .min_ts = min_ts,
            .max_ts = max_ts,
            .level = 0,
            .point_count = flushed_points,
        };
        self.files_gate.lockSharedUncancelable(io);
        var gate_held = true;
        defer if (gate_held) self.files_gate.unlockShared(io);
        publishing = true;
        try self.man.writeSlotAndPublish(io, &self.mu, .{
            .add_segments = (&new_seg)[0..1],
            .new_checkpoint_lsn = checkpoint_lsn,
        });

        // Reacquire engine.mu for the post-publish bookkeeping. Same
        // critical-section content as before, minus the manifest
        // mutation (already done inside writeSlotAndPublish).
        {
            self.mu.lockUncancelable(io);
            defer self.mu.unlock(io);

            mem.deinit();
            self.allocator.destroy(mem);
            self.flushing_mem = null;
            self.flushes_completed += 1;
            for (self.failing_segments.items) |*f| f.wait -|= 1;
            _ = self.counters.flush_count.fetchAdd(1, .release);
            _ = self.counters.flush_total_ns.fetchAdd(nowMonotonicNs() - t_start, .release);
            self.done_cv.broadcast(io);
        }

        // P-LOCK-003: WAL truncate runs OUTSIDE engine.mu. The
        // manifest above already records `checkpoint_lsn` as the new
        // durable boundary, so a failure here is non-fatal — it just
        // leaves space-reclaimable WAL bytes on disk. Surface the
        // failure through the background-error pipeline rather than
        // returning it, so the flush worker's error-path handler
        // does not double-bump the counters we already incremented
        // and does not try to deinit `flushing_mem` (which we
        // already cleared inside the lock).
        //
        // SONNY-6622: wal v0.1.24 compaction validates the whole log and
        // refuses, leaving the file untouched and the WAL reopened at its
        // last valid record, when any byte is not part of a valid record.
        // That is not a flush failure: the records it would drop are in
        // the segment and behind the manifest checkpoint, and appends keep
        // working. Count and log it instead of reporting a background
        // error; the next open reports or (torn tail) truncates the damage.
        self.wal.truncate(checkpoint_lsn) catch |err| switch (err) {
            error.WalEncryptionMismatch, error.WalAuthFailed, error.WalCorrupted => {
                _ = self.counters.wal_compactions_refused.fetchAdd(1, .release);
                log.warn(
                    "ts.wal compaction up to LSN {d} refused after flush ({s}); the WAL is unchanged and stays usable, but is not reclaimed until the damage is repaired",
                    .{ checkpoint_lsn, @errorName(err) },
                );
            },
            else => {
                self.mu.lockUncancelable(io);
                self.recordBackgroundErrorLocked(.flush, err);
                self.mu.unlock(io);
            },
        };

        self.files_gate.unlockShared(io);
        gate_held = false;

        self.triggerCompaction() catch |err| {
            // A failed compaction trigger is not fatal — the flush
            // itself already succeeded and persisted a new segment.
            // Record under the lock so callers can drain it via
            // `lastBackgroundError`.
            self.mu.lockUncancelable(io);
            self.recordBackgroundErrorLocked(.compaction, err);
            self.mu.unlock(io);
        };
    }

    /// Decide whether a background compaction is warranted and, if so,
    /// dispatch one. Implements the tiered policy that closes
    /// P-COMP-002:
    ///
    ///   * `l0_count >= kL0CompactionThreshold` -> submit L0->L1.
    ///   * Else if `l1_count >= kL1CompactionThreshold` -> submit L1->L2.
    ///   * Else no-op.
    ///
    /// L0 takes priority because it is the freshest tier and growing
    /// L0 directly inflates write amplification on the next compaction
    /// fan-in. We only consider L1 when L0 is already below its
    /// trigger — the binary `compaction_running` gate ensures only one
    /// pass runs at a time across any tier.
    fn triggerCompaction(self: *Engine) !void {
        const io = self.io;
        self.mu.lockUncancelable(io);
        const counts = self.countCompactableLocked();
        self.mu.unlock(io);
        const l0_count, const l1_count = try counts;

        var target_level: u8 = 0;
        var should_submit = false;
        if (l0_count >= kL0CompactionThreshold) {
            target_level = 0;
            should_submit = true;
        } else if (l1_count >= kL1CompactionThreshold) {
            target_level = 1;
            should_submit = true;
        }

        if (should_submit) {
            self.mu.lockUncancelable(io);
            defer self.mu.unlock(io);
            if (!self.compaction_running) {
                self.compaction_running = true;
                self.compaction_queued = true;
                self.pending_compaction_level = target_level;
                _ = self.pool.submit(compactionWorker, self, .{ .wait_group = &self.compaction_group }) catch {
                    self.compaction_queued = false;
                    self.compaction_running = false;
                    // No worker actually ran, so wake anyone parked
                    // on the "compaction_running == false" predicate.
                    self.done_cv.broadcast(io);
                };
            }
        }
    }

    /// Force compaction of every L0 segment, blocking until the
    /// resulting L1 segment is durable and the manifest references it.
    ///
    /// Differs from the automatic background trigger in two ways:
    ///
    ///   1. Ignores the `kL0CompactionThreshold` — a single L0 segment
    ///      is enough to trigger a merge into L1. This is intentional:
    ///      operators driving the CLI `compact` subcommand or a
    ///      maintenance script want a single deterministic action, not
    ///      a "maybe" depending on how many L0 files happen to exist.
    ///   2. Runs synchronously on the caller's thread. The thread pool
    ///      is not involved — there is no benefit to deferring work the
    ///      caller is already blocking on.
    ///
    /// Threading: takes the engine's lock for the manifest snapshot
    /// and the swap; the actual segment write happens unlocked.
    /// Concurrent `appendPoints` calls will block briefly while the
    /// final swap commits, but otherwise proceed normally.
    pub fn compactAll(self: *Engine) !void {
        const io = self.io;

        // Wait for any in-flight background compaction to drain. We do
        // not want two compactions racing over the same L0 segments.
        self.claimCompaction(io);

        // P-OBS-001: time the forced compaction body. Same accounting
        // policy as the background worker — counter bumps regardless
        // of success / failure.
        const t_start = nowMonotonicNs();

        defer {
            self.mu.lockUncancelable(io);
            _ = self.counters.compaction_count.fetchAdd(1, .release);
            _ = self.counters.compaction_total_ns.fetchAdd(nowMonotonicNs() - t_start, .release);
            self.compaction_running = false;
            self.done_cv.broadcast(io);
            self.mu.unlock(io);
        }

        try self.compactReadable(compactL0Forced);
    }

    /// Wait for the running compaction and keep others from starting, until
    /// the caller clears `compaction_running` and broadcasts `done_cv`.
    fn claimCompaction(self: *Engine, io: std.Io) void {
        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);
        while (self.compaction_running) self.waitWorkersLocked(io);
        self.compaction_running = true;
    }

    /// Run `pass`, and again without each segment it finds unreadable.
    /// Each of those is reported once as a background error.
    fn compactReadable(self: *Engine, comptime pass: fn (*Engine) anyerror!void) anyerror!void {
        const io = self.io;
        while (true) {
            const known = self.unreadable_segments.count();
            pass(self) catch |err| {
                self.mu.lockUncancelable(io);
                defer self.mu.unlock(io);
                if (self.unreadable_segments.count() == known) return err;
                self.recordBackgroundErrorLocked(.compaction, err);
                continue;
            };
            return;
        }
    }

    /// Inner body of `compactAll`. Lifted from `compactL0` with the
    /// threshold gate removed so the synchronous path can fold even a
    /// single L0 segment into L1.
    ///
    /// GAP-0010: overlap-aware. After picking the L0 set, any
    /// higher-level segment whose `[min_ts, max_ts]` intersects the
    /// L0 range is folded into the merge too — otherwise a flush
    /// containing an OoO point would produce an overlapping segment
    /// that compaction silently leaves on disk forever.
    fn compactL0Forced(self: *Engine) anyerror!void {
        const io = self.io;

        var input_segs = std.ArrayList(manifest.SegmentMeta).empty;
        defer input_segs.deinit(self.allocator);
        var new_seg_id: u64 = 0;

        {
            self.mu.lockUncancelable(io);
            defer self.mu.unlock(io);

            try self.collectOverlappingInputsLocked(.{ .source_level = 0, .require_source = false }, &input_segs);
            if (input_segs.items.len == 0) return;
            new_seg_id = self.man.getNextSegmentId();
        }

        // Forced L0 path: target the next tier above the highest input
        // level seen (matches the pure-fan-in semantic). If any L1+
        // segment got folded in via overlap, the output stays at that
        // tier (see `targetLevelForInputs`).
        const target_level = targetLevelForInputs(input_segs.items, 0);
        try self.runMergeAndCommit(io, input_segs.items, new_seg_id, target_level);
    }

    fn compactionWorker(ctx: *anyopaque, _: *thread_pool.TaskContext) void {
        var self = safety.castCtx(Engine, ctx);
        const t_start = nowMonotonicNs();
        const io = self.io;

        // Snapshot the dispatch level under the lock so a racing
        // `triggerCompaction` cannot clobber it mid-run. The trigger
        // path gates on `compaction_running` so the only legitimate
        // writer of `pending_compaction_level` at this point is the
        // one that just submitted us.
        self.mu.lockUncancelable(io);
        const level = self.pending_compaction_level;
        self.compaction_queued = false;
        self.mu.unlock(io);

        const result = switch (level) {
            0 => self.compactReadable(compactL0),
            1 => self.compactReadable(compactL1),
            else => self.compactReadable(compactL0), // defensive fall-through to L0
        };

        self.mu.lockUncancelable(io);
        if (result) |_| {} else |err| {
            self.recordBackgroundErrorLocked(.compaction, err);
        }
        // Always count completed compactions — success or failure —
        // so the rate reflects work attempted, not just successful work.
        _ = self.counters.compaction_count.fetchAdd(1, .release);
        _ = self.counters.compaction_total_ns.fetchAdd(nowMonotonicNs() - t_start, .release);
        self.compaction_running = false;
        self.done_cv.broadcast(io);
        self.mu.unlock(io);
    }

    /// Background L0->L1 compaction worker body.
    ///
    /// GAP-0010: overlap-aware. After picking the L0 set, any
    /// higher-level segment whose `[min_ts, max_ts]` intersects
    /// the L0 range is folded into the merge too. Without this,
    /// a flush containing an OoO point would produce an
    /// overlapping segment that the engine would never reconcile,
    /// breaking the query-ordering contract.
    fn compactL0(self: *Engine) anyerror!void {
        const io = self.io;

        var input_segs = std.ArrayList(manifest.SegmentMeta).empty;
        defer input_segs.deinit(self.allocator);
        var new_seg_id: u64 = 0;

        {
            self.mu.lockUncancelable(io);
            defer self.mu.unlock(io);

            const l0_count, _ = try self.countCompactableLocked();
            if (l0_count < kL0CompactionThreshold) return;

            try self.collectOverlappingInputsLocked(.{ .source_level = 0, .require_source = true }, &input_segs);
            if (input_segs.items.len == 0) return;
            new_seg_id = self.man.getNextSegmentId();
        }

        // Background L0 path: same target-level rule as the forced
        // path — climb to L1 by default, but stay at the highest input
        // level when an OoO overlap folded an L1+ segment in.
        const target_level = targetLevelForInputs(input_segs.items, 0);
        try self.runMergeAndCommit(io, input_segs.items, new_seg_id, target_level);
    }

    /// Background L1->L2 compaction worker body (P-COMP-002).
    ///
    /// Folds every L1 segment into a single L2 segment when the L1
    /// count crosses `kL1CompactionThreshold`. Without this trigger,
    /// L1 segments accumulate one-per-L0-fan-in and every query pays
    /// a linearly-growing segment-scan cost over the engine lifetime.
    ///
    /// L2->L3+ is not yet implemented; the same pattern can extend
    /// upward once an L2 trigger threshold becomes useful.
    ///
    /// Overlap-awareness: like L0->L1, we fold in any higher-level
    /// (L2+) segment whose timestamp range intersects the chosen L1
    /// set. Today no L2+ segments exist outside this path so the
    /// overlap fold is a no-op on the first pass; on subsequent
    /// passes it keeps the OoO reconciliation invariant intact.
    fn compactL1(self: *Engine) anyerror!void {
        const io = self.io;

        var input_segs = std.ArrayList(manifest.SegmentMeta).empty;
        defer input_segs.deinit(self.allocator);
        var new_seg_id: u64 = 0;

        {
            self.mu.lockUncancelable(io);
            defer self.mu.unlock(io);

            _, const l1_count = try self.countCompactableLocked();
            if (l1_count < kL1CompactionThreshold) return;

            try self.collectOverlappingInputsLocked(.{ .source_level = 1, .require_source = true }, &input_segs);
            if (input_segs.items.len == 0) return;
            new_seg_id = self.man.getNextSegmentId();
        }

        const target_level = targetLevelForInputs(input_segs.items, 1);
        try self.runMergeAndCommit(io, input_segs.items, new_seg_id, target_level);
    }

    /// Pure helper that computes the canonical output level for a
    /// completed compaction pass given the input segment set and the
    /// nominal "source" level the pass started from.
    ///
    /// Rules:
    ///   * Pure-source merge -> source+1 (standard tier promotion).
    ///   * Any input above source (folded in via the OoO overlap
    ///     scan) -> stay at the HIGHEST input level so the reconciled
    ///     segment replaces the older sibling at the same tier
    ///     rather than climbing the level ladder unboundedly with
    ///     every OoO arrival.
    fn targetLevelForInputs(inputs: []const manifest.SegmentMeta, source_level: u8) u8 {
        var max_level: u8 = source_level;
        for (inputs) |seg| {
            if (seg.level > max_level) max_level = seg.level;
        }
        // Pure-source: promote one tier. Mixed: stay at the highest
        // observed level (no unbounded climb on OoO overlap).
        return if (max_level == source_level) source_level + 1 else max_level;
    }

    /// Whether the points of `a` were written before those of `b`, for
    /// segments that overlap. A compaction takes every level-0 segment
    /// and what overlaps them, so what stays in level 0 is newer than all
    /// higher levels. Ids tell the age only within one level: the output
    /// of a compaction gets a higher id than a flush that ran meanwhile.
    fn olderThan(_: void, a: manifest.SegmentMeta, b: manifest.SegmentMeta) bool {
        return if (a.level == b.level) a.id < b.id else a.level > b.level;
    }

    /// Whether segment `id` overlaps an older one that is not in `doomed`.
    fn overlapsOlderKept(segs: []const manifest.SegmentMeta, doomed: []const u64, id: u64) bool {
        const newer = for (segs) |seg| {
            if (seg.id == id) break seg;
        } else return false;
        for (segs) |seg| {
            if (seg.max_ts < newer.min_ts or seg.min_ts > newer.max_ts) continue;
            if (!olderThan({}, seg, newer)) continue;
            if (std.mem.indexOfScalar(u64, doomed, seg.id) == null) return true;
        }
        return false;
    }

    /// The unreadable segments and all that overlap them, directly or
    /// through others. Caller owns the set and MUST hold `self.mu`.
    fn leftOutSegmentsLocked(self: *Engine) !std.AutoHashMapUnmanaged(u64, void) {
        var set: std.AutoHashMapUnmanaged(u64, void) = .empty;
        errdefer set.deinit(self.allocator);
        const segs = self.man.segments.items;
        for (segs) |seg| {
            if (self.unreadable_segments.contains(seg.id)) try set.put(self.allocator, seg.id, {});
        }
        for (self.failing_segments.items) |f| {
            if (f.wait > 0) try set.put(self.allocator, f.id, {});
        }
        if (set.count() == 0) return set;
        var grown = true;
        while (grown) {
            grown = false;
            for (segs) |seg| {
                if (set.contains(seg.id)) continue;
                for (segs) |other| {
                    if (!set.contains(other.id) or seg.max_ts < other.min_ts or seg.min_ts > other.max_ts) continue;
                    try set.put(self.allocator, seg.id, {});
                    grown = true;
                    break;
                }
            }
        }
        return set;
    }

    /// Count a failure to read segment `id`; after `kUnreadableLimit` of
    /// them compaction leaves it out for a while. Caller MUST hold `self.mu`.
    fn noteFailingLocked(self: *Engine, id: u64, err: anyerror) !void {
        const entry = for (self.failing_segments.items) |*f| {
            if (f.id == id) break f;
        } else blk: {
            try self.failing_segments.append(self.allocator, .{ .id = id });
            break :blk &self.failing_segments.items[self.failing_segments.items.len - 1];
        };
        entry.failures +|= 1;
        if (entry.failures < kUnreadableLimit) return;
        entry.wait = kUnreadableRetry;
        if (entry.failures > kUnreadableLimit) return;
        _ = self.counters.segments_set_aside.fetchAdd(1, .release);
        log.warn("segment {d} cannot be read ({s}); compaction leaves it out and tries it again later", .{ id, @errorName(err) });
    }

    fn forgetFailing(self: *Engine, io: std.Io, gone: []const manifest.SegmentMeta) void {
        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);
        var i: usize = 0;
        while (i < self.failing_segments.items.len) {
            const id = self.failing_segments.items[i].id;
            for (gone) |seg| {
                if (seg.id == id) {
                    _ = self.failing_segments.swapRemove(i);
                    break;
                }
            } else i += 1;
        }
    }

    /// The segments compaction leaves out as damaged or unreadable (not those
    /// held back only because they overlap one). Caller frees the slice.
    pub fn segmentsSetAside(self: *Engine, allocator: Allocator) ![]SetAside {
        const io = self.io;
        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);
        var out: std.ArrayListUnmanaged(SetAside) = .empty;
        errdefer out.deinit(allocator);
        var damaged = self.unreadable_segments.keyIterator();
        while (damaged.next()) |id| try out.append(allocator, .{ .segment_id = id.*, .reason = .damaged });
        for (self.failing_segments.items) |f| {
            if (f.failures >= kUnreadableLimit) try out.append(allocator, .{ .segment_id = f.id, .reason = .unreadable });
        }
        return out.toOwnedSlice(allocator);
    }

    /// Number of level-0 and level-1 segments a compaction would take.
    /// Caller MUST hold `self.mu`.
    fn countCompactableLocked(self: *Engine) !struct { usize, usize } {
        var left_out = try self.leftOutSegmentsLocked();
        defer left_out.deinit(self.allocator);
        var counts = [_]usize{ 0, 0 };
        for (self.man.segments.items) |seg| {
            if (seg.level < counts.len and !left_out.contains(seg.id)) counts[seg.level] += 1;
        }
        return .{ counts[0], counts[1] };
    }

    /// Selection policy for `collectOverlappingInputsLocked`.
    ///
    /// `source_level` is the tier whose segments are unconditionally
    /// pulled in as the primary inputs (L0 for the original
    /// background path; L1 for the P-COMP-002 path). Any segment at a
    /// HIGHER level whose `[min_ts, max_ts]` overlaps the source
    /// range is folded into the merge too — this preserves the OoO
    /// reconciliation invariant across tier boundaries.
    ///
    /// When `require_source` is true the selection aborts if no
    /// source-level segment is present (background-worker policy:
    /// the trigger gated on a non-zero count). When false, an empty
    /// source set is acceptable (forced-compaction operator policy).
    const InputSelection = struct {
        source_level: u8,
        require_source: bool,
    };

    /// Collect the input segment set for a compaction pass
    /// (GAP-0010, generalised in P-COMP-002 to non-zero source
    /// levels). Selects every segment at `policy.source_level`, then
    /// expands the set with any HIGHER-level segment that overlaps
    /// the chosen range. The result is sorted from the oldest to the
    /// newest segment, the order in which the compactor resolves equal
    /// timestamps.
    ///
    /// An unreadable segment stays where it is, and so does every segment
    /// that overlaps it, directly or through others: moving one of them to
    /// another level would change which of them is the newer one.
    ///
    /// Caller MUST hold `self.mu`.
    fn collectOverlappingInputsLocked(
        self: *Engine,
        policy: InputSelection,
        out: *std.ArrayList(manifest.SegmentMeta),
    ) !void {
        // First pass: collect source-level segments and bracket their
        // timestamp range.
        var src_min: i64 = std.math.maxInt(i64);
        var src_max: i64 = std.math.minInt(i64);
        var src_count: usize = 0;
        var left_out = try self.leftOutSegmentsLocked();
        defer left_out.deinit(self.allocator);
        for (self.man.segments.items) |seg| {
            if (seg.level == policy.source_level and !left_out.contains(seg.id)) {
                try out.append(self.allocator, seg);
                if (seg.min_ts < src_min) src_min = seg.min_ts;
                if (seg.max_ts > src_max) src_max = seg.max_ts;
                src_count += 1;
            }
        }

        if (policy.require_source and src_count == 0) return;

        // Second pass: any HIGHER-level segment overlapping the
        // source range gets folded in. The "overlap" test is the
        // standard closed-interval intersection: NOT (other.max <
        // src_min OR other.min > src_max). When there is no source
        // segment (forced path on an empty source tier), there's
        // nothing to overlap with, so the higher-level pass is a
        // no-op.
        if (src_count > 0) {
            for (self.man.segments.items) |seg| {
                if (seg.level <= policy.source_level or left_out.contains(seg.id)) continue;
                const overlaps = !(seg.max_ts < src_min or seg.min_ts > src_max);
                if (overlaps) try out.append(self.allocator, seg);
            }
        }

        std.mem.sort(manifest.SegmentMeta, out.items, {}, olderThan);
    }

    /// Run the actual merge and commit the result to the manifest.
    /// Hoisted out of `compactL0` / `compactL0Forced` so both paths
    /// share the same disk I/O, manifest swap, and cleanup body.
    ///
    /// P-LOCK-004 (Closed via publish-side COW carve-off): the heavy
    /// work -- opening input readers, running the compactor,
    /// writing+fsyncing the output segment -- already runs OUTSIDE
    /// `engine.mu`. The residual segment-list swap + manifest fsync
    /// is now also released from engine.mu: we stage the new segment
    /// list locally under engine.mu, release engine.mu, then publish
    /// via `man.writeSlotAndPublish` which holds its own internal
    /// `publish_mu` against the flush publish path. Concurrent
    /// queries + appends no longer wait for the compaction manifest
    /// fsync.
    fn runMergeAndCommit(
        self: *Engine,
        io: std.Io,
        input_segs: []const manifest.SegmentMeta,
        new_seg_id: u64,
        target_level: u8,
    ) !void {
        var paths = std.ArrayList([]const u8).empty;
        defer {
            for (paths.items) |p| self.allocator.free(p);
            paths.deinit(self.allocator);
        }

        var min_ts: i64 = std.math.maxInt(i64);
        var max_ts: i64 = std.math.minInt(i64);
        try paths.ensureTotalCapacity(self.allocator, input_segs.len);
        for (input_segs) |seg| {
            paths.appendAssumeCapacity(try segment.segmentPath(self.allocator, self.config.data_dir, seg.id));
            if (seg.min_ts < min_ts) min_ts = seg.min_ts;
            if (seg.max_ts > max_ts) max_ts = seg.max_ts;
        }

        const out_path = try segment.segmentPath(self.allocator, self.config.data_dir, new_seg_id);
        defer self.allocator.free(out_path);

        // GAP-0001: encryption descriptor for the compactor (no-op
        // when no key is configured).
        const in_seg_ids = try self.allocator.alloc(u64, input_segs.len);
        defer self.allocator.free(in_seg_ids);
        for (input_segs, 0..) |seg, i| in_seg_ids[i] = seg.id;
        const enc = try self.buildCompactionEncryption(in_seg_ids, new_seg_id);
        defer if (enc) |e| self.allocator.free(e.inputs);

        const in_points = try self.allocator.alloc(u64, input_segs.len);
        defer self.allocator.free(in_points);
        for (input_segs, 0..) |seg, i| in_points[i] = seg.point_count;

        var compactor = compaction.Compactor.init(self.allocator, self.pool);
        compactor.input_points = in_points;
        const out_points = compactor.compactSegmentsWithEncryption(paths.items, out_path, enc) catch |err| {
            // The inputs stay in the manifest. Nothing references the
            // partial output, and every later attempt gets a new id.
            std.Io.Dir.cwd().deleteFile(io, out_path) catch {};
            if (compactor.unreadable_input) |i| {
                self.mu.lockUncancelable(io);
                defer self.mu.unlock(io);
                try self.unreadable_segments.put(self.allocator, input_segs[i].id, {});
                _ = self.counters.segments_set_aside.fetchAdd(1, .release);
                log.warn("segment {d} is left out of compaction ({s})", .{ input_segs[i].id, @errorName(err) });
            }
            if (compactor.failed_input) |i| {
                self.mu.lockUncancelable(io);
                defer self.mu.unlock(io);
                try self.noteFailingLocked(input_segs[i].id, err);
            }
            return err;
        };

        // Output level rule (P-COMP-002 generalisation):
        //   * The caller supplies `target_level` based on which tier
        //     it set out to compact (`targetLevelForInputs`). This is
        //     `source+1` for a pure-source pass, or the highest input
        //     level when an OoO overlap folded a higher-tier segment
        //     in (so the reconciled segment replaces the older
        //     sibling at the same tier rather than climbing the
        //     ladder unboundedly).
        //   * Defensive floor: never DEMOTE below the highest input
        //     level. A future caller bug that under-counts the
        //     target would otherwise create a stranded
        //     lower-tier segment that compaction never picks up.
        var out_level: u8 = target_level;
        for (input_segs) |seg| {
            if (seg.level > out_level) out_level = seg.level;
        }

        // Publish via writeSlotAndPublish: it takes its own
        // publish_mu to serialise against the flush publish path on
        // the on-disk slot write + fsync, reads the LATEST published
        // segment list inside publish_mu (so it observes any
        // segment a concurrent flush has already published), applies
        // the delta (remove the compacted inputs, add the new output
        // segment), writes + fsyncs the inactive ping-pong slot,
        // then briefly reacquires engine.mu for the in-memory
        // segment-list + counter swap. engine.mu is NOT held during
        // the fsync; concurrent queries + appends proceed.
        //
        // new_checkpoint_lsn = null: compaction does NOT advance
        // the WAL checkpoint. publish_mu serialises us against a
        // concurrent flush publish that DOES advance it, so the
        // prior value we preserve here cannot regress the
        // flush-published value.
        const new_seg = manifest.SegmentMeta{
            .id = new_seg_id,
            .min_ts = min_ts,
            .max_ts = max_ts,
            .level = out_level,
            .point_count = out_points,
        };
        self.files_gate.lockSharedUncancelable(io);
        defer self.files_gate.unlockShared(io);
        try self.man.writeSlotAndPublish(io, &self.mu, .{
            .remove_ids = in_seg_ids,
            .add_segments = (&new_seg)[0..1],
            .new_checkpoint_lsn = null,
        });

        // Publish first, then wait for every query that could have captured
        // the old segment list before invalidating or unlinking its files.
        self.query_files.lockUncancelable(io);
        defer self.query_files.unlock(io);

        // P-IO-001: invalidate FD cache entries for the compacted
        // segments before unlinking. Refcount-safe: deferred close
        // for entries still borrowed by an in-flight query.
        self.forgetFailing(io, input_segs);
        for (input_segs) |seg| self.reader_cache.invalidate(io, seg.id);

        for (paths.items) |p| {
            std.Io.Dir.cwd().deleteFile(io, p) catch |err| {
                // The new compacted segment is already durable and
                // referenced by the manifest; the old segment file
                // is now an orphan on disk. Surface the failure so
                // operators can find and reclaim the leak via
                // `lastBackgroundError` / `error_callback` instead
                // of silently dropping it on the floor.
                self.mu.lockUncancelable(io);
                self.recordBackgroundErrorLocked(.compaction, err);
                self.mu.unlock(io);
            };
        }
    }

    /// Remove every segment whose `max_ts` is older than
    /// `now - config.retention_max_age_ms`. Returns the number of
    /// segments removed.
    ///
    /// Semantics:
    ///
    /// - Whole-segment only. A segment is removed iff its ENTIRE
    ///   timestamp range is older than the cutoff. Segments
    ///   straddling the cutoff (some points older, some newer) are
    ///   left in place; rewriting them would require a per-block
    ///   compaction pass that is out of scope for this entry point.
    ///   Operators who need that can invoke `compactAll` first; a
    ///   future commit may add a `pruneAndRewrite` helper.
    /// - Idempotent. Calling twice in quick succession (no new data
    ///   written) is safe; the second call removes nothing.
    /// - Atomic at the manifest level. The new segment list is saved
    ///   to the manifest BEFORE the segment files are unlinked, so a
    ///   crash mid-prune leaves orphan files on disk but never a
    ///   stale pointer in the manifest. The next prune (or operator
    ///   cleanup) reclaims the orphans.
    /// - No-op when `config.retention_max_age_ms == null`.
    ///
    /// Threading: takes the engine's lock for the manifest swap.
    /// Concurrent appends, queries, and compactions are blocked
    /// only briefly during the swap; the actual unlink loop runs
    /// without the lock to avoid stalling other ops on slow disks.
    pub fn pruneExpired(self: *Engine) !u32 {
        const max_age = self.config.retention_max_age_ms orelse return 0;
        const io = self.io;

        const now = self.config.retention_now_override orelse blk: {
            const ts_ns = std.Io.Clock.Timestamp.now(io, .real).raw.nanoseconds;
            break :blk @divTrunc(ts_ns, std.time.ns_per_ms);
        };
        const cutoff = now -| max_age;

        // A compaction would write the points of a segment removed here to
        // its output, and one removed by it is no longer ours to remove.
        self.claimCompaction(io);
        defer {
            self.mu.lockUncancelable(io);
            self.compaction_running = false;
            self.done_cv.broadcast(io);
            self.mu.unlock(io);
        }

        var doomed_ids = std.ArrayList(u64).empty;
        defer doomed_ids.deinit(self.allocator);

        {
            self.mu.lockUncancelable(io);
            defer self.mu.unlock(io);

            const segs = self.man.segments.items;
            for (segs) |seg| {
                if (seg.max_ts < cutoff) {
                    try doomed_ids.append(self.allocator, seg.id);
                }
            }
            // Removing a newer segment would bring back what it overwrote in
            // an older one that stays.
            var i: usize = 0;
            while (i < doomed_ids.items.len) {
                if (overlapsOlderKept(segs, doomed_ids.items, doomed_ids.items[i])) {
                    _ = doomed_ids.orderedRemove(i);
                    i = 0;
                } else i += 1;
            }

            if (doomed_ids.items.len == 0) return 0;
        }

        // Publish the prune via writeSlotAndPublish so the manifest
        // fsync runs OUTSIDE engine.mu (publish_mu only). The delta
        // is "remove every doomed id"; writeSlotAndPublish reads the
        // current segment list inside publish_mu and applies the
        // delta against the latest published state, so a concurrent
        // flush publish that just added a new segment is preserved.
        self.files_gate.lockSharedUncancelable(io);
        defer self.files_gate.unlockShared(io);
        try self.man.writeSlotAndPublish(io, &self.mu, .{
            .remove_ids = doomed_ids.items,
        });

        self.query_files.lockUncancelable(io);
        defer self.query_files.unlock(io);

        // P-IO-001: invalidate FD cache entries for the pruned
        // segments before unlinking. Cache invalidate is refcount-
        // safe — in-flight queries finish on the live FD, then the
        // cache slot is reclaimable on the next eviction round.
        for (doomed_ids.items) |id| self.reader_cache.invalidate(io, id);

        // Best-effort unlink of the doomed files. A failure here
        // leaves an orphan on disk but the manifest is already
        // correct; surface the error via the background-error
        // pipeline so operators can reclaim space later.
        for (doomed_ids.items) |id| {
            const p = try segment.segmentPath(self.allocator, self.config.data_dir, id);
            defer self.allocator.free(p);
            std.Io.Dir.cwd().deleteFile(io, p) catch |err| {
                self.mu.lockUncancelable(io);
                self.recordBackgroundErrorLocked(.compaction, err);
                self.mu.unlock(io);
            };
        }

        return @intCast(doomed_ids.items.len);
    }

    /// Query all points in the inclusive timestamp range
    /// `[start_ts, end_ts]` for `series_id`, returning a `MergeIterator`
    /// that streams the points in ascending order of time, one per
    /// timestamp. When a timestamp was written more than once, the value
    /// written last counts. (Versions before 0.2.28 sorted the points of a
    /// flush by value; there the highest value counts.)
    ///
    /// The iterator merges three sources: the active memtable, the
    /// flushing memtable (if any), and every overlapping on-disk
    /// segment. Segment blocks are decoded on the fly via Gorilla.
    ///
    /// Allocator ownership: every allocation made for the returned
    /// iterator (the iterator itself, its child `SliceIterator`s, and
    /// the decoded `Point` slices that back them) is made on `arena`.
    /// The caller MUST keep `arena` alive for the lifetime of the
    /// iterator, and must NOT call `deinit` on the iterator — freeing
    /// the arena reclaims everything in one shot. This is intentional:
    /// it removes the need for per-iterator cleanup paths and lets
    /// callers drive multiple queries off the same arena cheaply.
    ///
    /// Threading: takes the engine's shared lock for the duration of
    /// the call (so concurrent appends are blocked while the query is
    /// reading the manifest segment list). The returned iterator is
    /// independent: once the call returns, segments may be compacted
    /// out from underneath it (segment readers were opened during the
    /// call and the decoded points have been copied into arena memory).
    ///
    /// Errors:
    /// - `error.OutOfMemory` from the arena.
    /// - Missing or unreadable segment files and corrupt blocks propagate;
    ///   a successful query never silently omits a referenced segment.
    pub fn queryPoints(self: *Engine, arena: Allocator, series_id: types.SeriesId, start_ts: i64, end_ts: i64) !*iterator.MergeIterator {
        const io = self.io;

        // GAP-0002 / SEC-007: route through the pluggable authoriser
        // BEFORE any segment reader is acquired or memtable scanned.
        // A denied check returns immediately; no iterator is
        // allocated, no FD cache slot is touched, and no counter is
        // bumped (the counter bump is gated behind a successful
        // return).
        if (self.config.access_controller) |ac| {
            try ac.check(ac.ctx, .query, series_id);
        }

        // P-OBS-001: latency timer. Covers iterator setup +
        // memtable scan + every segment open/decode. Iteration
        // performed by the caller after we return is NOT included.
        const t_start = nowMonotonicNs();
        var points_added: u64 = 0;

        const merge_it = try arena.create(iterator.MergeIterator);
        merge_it.* = iterator.MergeIterator.init(arena);

        // A manifest snapshot preserves metadata, not the files it names.
        // Hold the shared file lease before capturing the current manifest so
        // compaction/prune cannot unlink a segment before we open its reader.
        self.query_files.lockSharedUncancelable(io);
        defer self.query_files.unlockShared(io);

        var in_flushing: []const types.Point = &.{};
        var in_active: []const types.Point = &.{};
        const segments = blk: {
            self.mu.lockUncancelable(io);
            defer self.mu.unlock(io);

            // Capture the authoritative segment list and both memtables under
            // one lock. A flush cannot disappear between separate snapshots.
            // Copy the live list rather than the optional COW snapshot, whose
            // publication can lag after an allocation failure.
            const segments = try arena.dupe(manifest.SegmentMeta, self.man.segments.items);
            if (self.flushing_mem) |fm| {
                in_flushing = try queryMemtable(arena, fm, series_id, start_ts, end_ts);
            }
            in_active = try queryMemtable(arena, self.active_mem.load(.acquire), series_id, start_ts, end_ts);
            break :blk segments;
        };
        std.mem.sort(manifest.SegmentMeta, segments, {}, olderThan);

        // Decode without engine.mu. Concurrent queries share the lease;
        // appends and manifest publication can still make progress.
        for (segments) |seg| {
            if (seg.min_ts > end_ts or seg.max_ts < start_ts) continue;
            try self.querySegment(arena, io, seg, series_id, start_ts, end_ts, merge_it, &points_added);
        }
        // The merge takes its sources from the oldest to the newest.
        for ([_][]const types.Point{ in_flushing, in_active }) |points| {
            if (points.len == 0) continue;
            points_added += points.len;
            const slice_it = try arena.create(iterator.SliceIterator);
            slice_it.* = .{ .slice = points };
            try merge_it.addIterator(slice_it.iterator());
        }

        // Counters are atomic (P-LOCK-005 partial); no lock needed.
        _ = self.counters.query_count.fetchAdd(1, .release);
        _ = self.counters.query_points_returned.fetchAdd(points_added, .release);
        _ = self.counters.query_total_ns.fetchAdd(nowMonotonicNs() - t_start, .release);
        return merge_it;
    }

    /// The points for `series_id` in `[start_ts, end_ts]` of a memtable,
    /// allocated on the supplied arena.
    ///
    /// P-LOCK-005: the memtable's `copySortedPoints` takes the
    /// relevant shard mutex internally, lazy-sorts the per-series
    /// list on demand (P-ALGO-003), and copies the snapshot into
    /// caller-supplied arena memory. The shard mutex serialises
    /// against concurrent `appendPoints` targeting the same shard;
    /// inserts on other shards proceed in parallel.
    fn queryMemtable(
        arena: Allocator,
        mem: *memtable.Memtable,
        series_id: types.SeriesId,
        start_ts: i64,
        end_ts: i64,
    ) ![]const types.Point {
        var sorted_buf = std.ArrayListUnmanaged(types.Point).empty;
        // sorted_buf lives in arena memory; no explicit deinit.
        try mem.copySortedPoints(series_id, arena, &sorted_buf);

        var filtered_pts = std.ArrayListUnmanaged(types.Point).empty;
        for (sorted_buf.items) |pt| {
            if (pt.ts >= start_ts and pt.ts <= end_ts) {
                try filtered_pts.append(arena, pt);
            }
        }
        return filtered_pts.toOwnedSlice(arena);
    }

    /// Open `seg` from disk and append any overlapping blocks for
    /// `series_id` to `merge_it`.
    ///
    /// Error handling, post Q-REL-003 / Q-REL-009 / Q-REL-010:
    ///
    /// - The caller holds query_files shared, so engine-managed retirement
    ///   cannot remove a captured segment before it is opened. Every open
    ///   error propagates, including FileNotFound from external file loss.
    /// - Block iterator and decode errors propagate — they indicate
    ///   on-disk corruption that the caller should know about
    ///   instead of silently receiving truncated results.
    /// - Arena allocation failures propagate; the caller is the only
    ///   place that knows how to surface them up the stack.
    fn querySegment(
        self: *Engine,
        arena: Allocator,
        io: std.Io,
        seg: manifest.SegmentMeta,
        series_id: types.SeriesId,
        start_ts: i64,
        end_ts: i64,
        merge_it: *iterator.MergeIterator,
        points_added: *u64,
    ) !void {
        const p = try segment.segmentPath(self.allocator, self.config.data_dir, seg.id);
        defer self.allocator.free(p);

        // P-IO-001 / P-MEM-006: borrow a cached reader instead of
        // opening from scratch. Cache lookup is O(1) under its own
        // mutex; the engine lock is NOT held here.
        const reader_ptr = try self.reader_cache.acquire(io, seg.id, p, self.segmentEncryptionContext(seg.id), seg.point_count);
        defer self.reader_cache.release(io, seg.id);

        // P-ALGO-001 (partial): consult the segment's optional footer
        // index first. When present + the series has an entry, jump
        // directly to the first matching block and cap the scan at
        // the recorded block_count. When absent (legacy segment) or
        // the series is not present (also a fast O(log series) NO),
        // fall back to the existing full-scan loop unchanged.
        var block_it = reader_ptr.iterator();
        var remaining_blocks: ?u32 = null;
        if (reader_ptr.findSeries(series_id)) |hit| {
            block_it = reader_ptr.seek(hit);
            remaining_blocks = hit.count;
        } else if (reader_ptr.footer != null) {
            // Footer present and the series is not indexed -> the
            // segment provably has no blocks for `series_id`. Skip
            // the entire segment without a single header read.
            return;
        }

        while (true) {
            if (remaining_blocks) |rem| {
                if (rem == 0) break;
            }
            const maybe_block = try block_it.next();
            const block = maybe_block orelse break;
            if (remaining_blocks) |rem| remaining_blocks = rem - 1;

            // A block is skipped for what its header says, so the header is
            // checked first: damage is an error, not a gap in the result.
            if (block.header.series_id != series_id) {
                if (!reader_ptr.encrypted) {
                    try block.verify(self.allocator);
                } else if (remaining_blocks != null) {
                    // Only the index can contradict the id here.
                    return error.BlockCorrupted;
                }
                // Not consecutive, though indexed: look at all that follow.
                remaining_blocks = null;
                continue;
            }
            if (block.header.stats.max_ts < start_ts or block.header.stats.min_ts > end_ts) {
                try block.verify(self.allocator);
                continue;
            }

            const pts = block.decodePoints(arena) catch |err| pts: {
                if (err != error.LegacyTimestampMismatch or self.config.legacy_timestamps == .fail) return err;
                const raw = try block.decodePointsAsWritten(arena);
                std.sort.block(types.Point, raw, {}, struct {
                    fn lessThan(_: void, a: types.Point, b: types.Point) bool {
                        return a.ts < b.ts;
                    }
                }.lessThan);
                _ = self.counters.legacy_blocks_as_decoded.fetchAdd(1, .release);
                break :pts raw;
            };
            var filtered_pts = std.ArrayListUnmanaged(types.Point).empty;
            for (pts) |pt| {
                if (pt.ts >= start_ts and pt.ts <= end_ts) {
                    try filtered_pts.append(arena, pt);
                }
            }
            if (filtered_pts.items.len == 0) continue;

            points_added.* += filtered_pts.items.len;
            var slice_it = try arena.create(iterator.SliceIterator);
            slice_it.* = .{ .slice = try filtered_pts.toOwnedSlice(arena) };
            try merge_it.addIterator(slice_it.iterator());
        }
    }

    /// Keep the files of the store consistent with each other until
    /// `releaseFiles`: no manifest is published, no WAL record trimmed and
    /// no segment file deleted. A copy of the directory made meanwhile has
    /// every point appended before the call. `backup.snapshot` does this
    /// itself; a caller with a copy of its own needs the pair.
    ///
    /// Appends and queries go on. The WAL grows at its end, so copy it only
    /// as far as it reaches when the copy begins (`std.Io.Dir.copyFile`
    /// expects a file that does not grow). The copy may end in a partial
    /// record, which the next open drops. A file
    /// that no manifest lists may be a segment still being written.
    /// Flushes and compactions wait, and with them, once the memtables are
    /// full, appends: keep the hold short. The holder must not call
    /// `flush`, `sync`, `compactAll`, `pruneExpired` or `deinit`.
    pub fn holdFiles(self: *Engine) void {
        self.files_gate.lockUncancelable(self.io);
    }

    /// End a `holdFiles`.
    pub fn releaseFiles(self: *Engine) void {
        self.files_gate.unlock(self.io);
    }

    /// Force the WAL and manifest to durable storage (fsync the WAL,
    /// re-write the manifest to its current dual-file slot).
    ///
    /// This does NOT flush the active memtable to a segment — use
    /// `flush()` for that. `sync()` provides a "make currently
    /// accepted appends durable" guarantee without paying the cost of
    /// closing the active memtable.
    ///
    /// Threading: takes the engine's exclusive lock; concurrent
    /// `appendPoints` calls will block briefly while `sync()` is in
    /// flight. Safe to call from any thread.
    ///
    /// Errors: WAL fsync or manifest write errors bubble up unchanged.
    pub fn sync(self: *Engine) !void {
        const io = self.io;
        // WAL sync is internally serialised via the WAL's own
        // mutex; no need to hold engine.mu around it.
        try self.wal.sync();
        self.files_gate.lockSharedUncancelable(io);
        defer self.files_gate.unlockShared(io);
        // Persist the current manifest state via writeSlotAndPublish
        // with an empty delta. publish_mu inside writeSlotAndPublish
        // serialises us against concurrent flush + compact publishes
        // on the on-disk slot, and the engine.mu reacquire AT THE
        // END keeps the in-memory swap atomic against engine.mu-
        // protected readers. Lock order publish_mu -> engine.mu,
        // matching the carve-off invariant.
        try self.man.writeSlotAndPublish(io, &self.mu, .{});
    }
};

test "Engine basic operations" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const data_dir = try tmp.dir.realPathFileAlloc(std.Io.Threaded.global_single_threaded.io(), ".", allocator);
    defer allocator.free(data_dir);

    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    var engine = try Engine.init(allocator, .{
        .data_dir = data_dir,
        .max_memtable_points = 5,
    }, &pool);
    defer engine.deinit();

    const pts = [_]types.Point{
        .{ .ts = 1000, .value = 10 },
        .{ .ts = 2000, .value = 20 },
    };

    try engine.appendPoints(1, &pts);
    try engine.appendPoints(1, &pts);

    // Wait for async flush to finish
    try engine.flush();

    try std.testing.expectEqual(@as(usize, 1), engine.man.segments.items.len);
}

test "Engine: appendPoints round-trips multiple variable-sized batches (P-LOCK-005)" {
    // Post-P-LOCK-005 the engine no longer reuses an internal scratch
    // buffer for the WAL payload (the single-owner contract required
    // `engine.mu`, which serialised all writers — see encodeAppend-
    // PointsPayload's comment). Each appendPoints allocates and frees
    // its own buffer. The behavioural contract this test enforces is
    // the same as the old P-MEM-003 test: multiple variable-sized
    // batches in a row round-trip cleanly through the WAL.
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = std.Io.Threaded.global_single_threaded.io();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);

    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    var engine = try Engine.init(allocator, .{
        .data_dir = data_dir,
        .max_memtable_points = 1_000_000,
    }, &pool);
    defer engine.deinit();

    // Three batches of different sizes — small, smaller, bigger.
    try engine.appendPoints(1, &.{
        .{ .ts = 1, .value = 10 },
        .{ .ts = 2, .value = 20 },
        .{ .ts = 3, .value = 30 },
        .{ .ts = 4, .value = 40 },
    });
    try engine.appendPoints(2, &.{.{ .ts = 5, .value = 50 }});
    var bigger: [16]types.Point = undefined;
    for (&bigger, 0..) |*p, i| p.* = .{ .ts = @intCast(100 + i), .value = @intCast(i) };
    try engine.appendPoints(3, &bigger);

    // Verify the points round-trip cleanly via query — no
    // payload encoding corruption.
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const arena_alloc = arena.allocator();
    var merge_it = try engine.queryPoints(arena_alloc, 1, 0, 1000);
    var count: usize = 0;
    while (merge_it.next()) |_| count += 1;
    try std.testing.expectEqual(@as(usize, 4), count);
}

test "Engine: appendPoints rejects oversized batch" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = std.Io.Threaded.global_single_threaded.io();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);

    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    var engine = try Engine.init(allocator, .{
        .data_dir = data_dir,
        .max_memtable_points = 1_000_000,
    }, &pool);
    defer engine.deinit();

    // Constructing an actual MAX_APPEND_BATCH_POINTS+1 slice would
    // be wasteful; we synthesise a fake-length slice via a
    // zero-stride pointer trick that the type system accepts but
    // we never read from (the size check rejects before any deref).
    const fake_len = limits.MAX_APPEND_BATCH_POINTS + 1;
    const stub_pt: types.Point = .{ .ts = 0, .value = 0 };
    const oversize: []const types.Point = @as([*]const types.Point, @ptrCast(&stub_pt))[0..fake_len];

    try std.testing.expectError(error.BatchTooLarge, engine.appendPoints(1, oversize));
}

test "Engine: validateDataDir rejects empty and traversal" {
    try std.testing.expectError(error.InvalidDataDir, Engine.validateDataDir(""));
    try std.testing.expectError(error.PathTraversal, Engine.validateDataDir("../etc"));
    try std.testing.expectError(error.PathTraversal, Engine.validateDataDir("foo/../bar"));
    try Engine.validateDataDir("/tmp/safe");
    try Engine.validateDataDir("relative/safe");
}

test "Engine: lastBackgroundError is null on clean operation and drains" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = std.Io.Threaded.global_single_threaded.io();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);

    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    var engine = try Engine.init(allocator, .{
        .data_dir = data_dir,
        .max_memtable_points = 100,
    }, &pool);
    defer engine.deinit();

    // Clean engine: nothing in the slot.
    try std.testing.expect(engine.lastBackgroundError() == null);

    // Synthesise a worker error to prove the slot/callback wiring
    // works end-to-end without depending on filesystem races.
    {
        engine.mu.lockUncancelable(io);
        engine.recordBackgroundErrorLocked(.flush, error.TestInjected);
        engine.mu.unlock(io);
    }
    const err = engine.lastBackgroundError();
    try std.testing.expect(err != null);
    try std.testing.expect(err.? == error.TestInjected);

    // Slot must be drained after a read.
    try std.testing.expect(engine.lastBackgroundError() == null);
}

test "Engine: compactAll folds L0 segments into a single L1 segment" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = std.Io.Threaded.global_single_threaded.io();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);

    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    var engine = try Engine.init(allocator, .{
        .data_dir = data_dir,
        .max_memtable_points = 2,
    }, &pool);
    defer engine.deinit();

    // Drive enough appends to produce two L0 segments via the
    // auto-flush threshold (memtable holds at most 2 points).
    try engine.appendPoints(1, &.{ .{ .ts = 1, .value = 1 }, .{ .ts = 2, .value = 2 } });
    try engine.flush();
    try engine.appendPoints(1, &.{ .{ .ts = 3, .value = 3 }, .{ .ts = 4, .value = 4 } });
    try engine.flush();

    try std.testing.expect(engine.man.segments.items.len >= 2);

    // Forced compaction should consolidate them regardless of the
    // background threshold.
    try engine.compactAll();

    var l0_count: usize = 0;
    var l1_count: usize = 0;
    for (engine.man.segments.items) |seg| {
        if (seg.level == 0) l0_count += 1;
        if (seg.level == 1) l1_count += 1;
    }
    try std.testing.expectEqual(@as(usize, 0), l0_count);
    try std.testing.expectEqual(@as(usize, 1), l1_count);

    // Data should still be queryable after compaction.
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    var it = try engine.queryPoints(arena.allocator(), 1, 0, 100);
    var count: usize = 0;
    while (it.next()) |_| count += 1;
    try std.testing.expectEqual(@as(usize, 4), count);
}

test "Engine: compactAll is a no-op when there are no L0 segments" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = std.Io.Threaded.global_single_threaded.io();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);

    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    var engine = try Engine.init(allocator, .{
        .data_dir = data_dir,
        .max_memtable_points = 100,
    }, &pool);
    defer engine.deinit();

    try engine.compactAll();
    try std.testing.expectEqual(@as(usize, 0), engine.man.segments.items.len);
}

test "Engine: error_callback fires when a background error is recorded" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = std.Io.Threaded.global_single_threaded.io();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);

    const Trace = struct {
        var count: usize = 0;
        var last_phase: BgPhase = undefined;
        var last_err: anyerror = undefined;

        fn cb(_: *anyopaque, phase: BgPhase, err: anyerror) void {
            count += 1;
            last_phase = phase;
            last_err = err;
        }

        fn reset() void {
            count = 0;
        }
    };
    Trace.reset();

    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    var engine = try Engine.init(allocator, .{
        .data_dir = data_dir,
        .max_memtable_points = 100,
        .error_callback = Trace.cb,
    }, &pool);
    defer engine.deinit();

    {
        engine.mu.lockUncancelable(io);
        engine.recordBackgroundErrorLocked(.compaction, error.TestInjected);
        engine.mu.unlock(io);
    }

    try std.testing.expectEqual(@as(usize, 1), Trace.count);
    try std.testing.expectEqual(BgPhase.compaction, Trace.last_phase);
    try std.testing.expect(Trace.last_err == error.TestInjected);
}

test "Engine: WAL encryption key round-trips append/recover/query" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = std.Io.Threaded.global_single_threaded.io();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);

    const key: [32]u8 = [_]u8{0x42} ** 32;

    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    // Phase 1: open with key, append, close WITHOUT flush — the
    // data lives only in the (encrypted) WAL.
    {
        var eng = try Engine.init(allocator, .{
            .data_dir = data_dir,
            .max_memtable_points = 1_000_000,
            .encryption_key = key,
        }, &pool);
        defer eng.deinit();

        const pts = [_]types.Point{
            .{ .ts = 1, .value = 11 },
            .{ .ts = 2, .value = 22 },
            .{ .ts = 3, .value = 33 },
        };
        try eng.appendPoints(7, &pts);
        try eng.sync();
    }

    // Phase 2: reopen with the SAME key, WAL replay should succeed
    // and the points come back via the active memtable.
    {
        var eng = try Engine.init(allocator, .{
            .data_dir = data_dir,
            .max_memtable_points = 1_000_000,
            .encryption_key = key,
        }, &pool);
        defer eng.deinit();

        try std.testing.expectEqual(@as(usize, 3), eng.active_mem.load(.acquire).point_count.load(.acquire));

        var arena = std.heap.ArenaAllocator.init(allocator);
        defer arena.deinit();
        var it = try eng.queryPoints(arena.allocator(), 7, 0, 100);
        var count: usize = 0;
        while (it.next()) |_| count += 1;
        try std.testing.expectEqual(@as(usize, 3), count);
    }
}

test "Engine: reopening with a different key fails closed (GAP-0001)" {
    // Post-GAP-0001 (manifest TDE), opening with the wrong key fails
    // CLOSED at the manifest layer rather than silently degrading
    // to "WAL records silently dropped". This is the correct
    // security contract: an attacker who possesses the on-disk
    // bytes without the key must not be able to bring the engine
    // up at all, because doing so could:
    //   * issue a new save() that clobbers the legitimate manifest,
    //   * accept new appends that are unrelated to the existing
    //     series namespace.
    // The pre-Manifest-TDE behaviour (engine opens, memtable empty)
    // is replaced by an explicit `error.DecryptionFailed`.
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = std.Io.Threaded.global_single_threaded.io();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);

    const key_a: [32]u8 = [_]u8{0xAA} ** 32;
    const key_b: [32]u8 = [_]u8{0xBB} ** 32;

    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    // Phase 1: write under key_a, sync (which writes the encrypted
    // manifest), close.
    {
        var eng = try Engine.init(allocator, .{
            .data_dir = data_dir,
            .max_memtable_points = 1_000_000,
            .encryption_key = key_a,
        }, &pool);
        defer eng.deinit();
        try eng.appendPoints(1, &.{.{ .ts = 1, .value = 11 }});
        try eng.sync();
    }

    // Phase 2: reopen with key_b — must fail closed.
    try std.testing.expectError(error.DecryptionFailed, Engine.init(allocator, .{
        .data_dir = data_dir,
        .max_memtable_points = 1_000_000,
        .encryption_key = key_b,
    }, &pool));
}

test "Engine: reopening an encrypted manifest with no key fails closed (GAP-0001)" {
    // Symmetric to the wrong-key case: opening an encrypted
    // (TSMNF002) manifest with no key must also fail closed, NOT
    // silently downgrade to "engine starts empty". This is the
    // contract that protects against an attacker who learns the
    // data_dir path but does not possess the key — they cannot
    // bring the engine up and start fresh on top of the existing
    // ciphertext slots.
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = std.Io.Threaded.global_single_threaded.io();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);

    const key_a: [32]u8 = [_]u8{0x77} ** 32;
    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    {
        var eng = try Engine.init(allocator, .{
            .data_dir = data_dir,
            .max_memtable_points = 1_000_000,
            .encryption_key = key_a,
        }, &pool);
        defer eng.deinit();
        try eng.appendPoints(1, &.{.{ .ts = 1, .value = 1 }});
        try eng.sync();
    }

    // Reopen without a key: manifest decryption fails before any
    // WAL is touched, so the call returns DecryptionFailed.
    try std.testing.expectError(error.DecryptionFailed, Engine.init(allocator, .{
        .data_dir = data_dir,
        .max_memtable_points = 1_000_000,
        .encryption_key = null,
    }, &pool));
}

test "Engine: AccessController denies appendPoints with AccessDenied (GAP-0002 / SEC-007)" {
    // Wires DenyAllAccessController and proves:
    //   1. appendPoints surfaces error.AccessDenied,
    //   2. NO WAL record was written (the seam runs before any
    //      mutation),
    //   3. counters did not bump (also gated behind the seam).
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = std.Io.Threaded.global_single_threaded.io();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);

    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    var engine = try Engine.init(allocator, .{
        .data_dir = data_dir,
        .max_memtable_points = 100,
        .access_controller = DenyAllAccessController,
    }, &pool);
    defer engine.deinit();

    try std.testing.expectError(
        error.AccessDenied,
        engine.appendPoints(1, &.{.{ .ts = 1, .value = 1 }}),
    );

    // No state mutation, no counter bump.
    const stats = engine.stats();
    try std.testing.expectEqual(@as(u64, 0), stats.append_count);
    try std.testing.expectEqual(@as(u64, 0), stats.append_points);
    try std.testing.expectEqual(@as(usize, 0), engine.active_mem.load(.acquire).point_count.load(.acquire));
}

test "Engine: AccessController denies queryPoints with AccessDenied (GAP-0002 / SEC-007)" {
    // Symmetric coverage for the read path.
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = std.Io.Threaded.global_single_threaded.io();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);

    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    var engine = try Engine.init(allocator, .{
        .data_dir = data_dir,
        .max_memtable_points = 100,
        .access_controller = DenyAllAccessController,
    }, &pool);
    defer engine.deinit();

    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    try std.testing.expectError(
        error.AccessDenied,
        engine.queryPoints(arena.allocator(), 1, 0, 100),
    );

    // No counter bump on a denied query either.
    const stats = engine.stats();
    try std.testing.expectEqual(@as(u64, 0), stats.query_count);
}

test "Engine: PermissiveAccessController allows operations (GAP-0002 / SEC-007)" {
    // Confirms the explicit allow-all reference implementation is
    // a no-op functionally — appends succeed, queries return data.
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = std.Io.Threaded.global_single_threaded.io();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);

    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    var engine = try Engine.init(allocator, .{
        .data_dir = data_dir,
        .max_memtable_points = 100,
        .access_controller = PermissiveAccessController,
    }, &pool);
    defer engine.deinit();

    try engine.appendPoints(1, &.{
        .{ .ts = 1, .value = 11 },
        .{ .ts = 2, .value = 22 },
    });

    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    var it = try engine.queryPoints(arena.allocator(), 1, 0, 100);
    var count: usize = 0;
    while (it.next()) |_| count += 1;
    try std.testing.expectEqual(@as(usize, 2), count);
}

test "Engine: AccessController receives the correct op and series_id (GAP-0002)" {
    // Captures the (op, series_id) the engine actually passes into
    // the controller. This is the contract the caller relies on
    // when implementing per-tenant ACL lookups.
    const Trace = struct {
        var last_op: AccessOp = .append;
        var last_series_id: types.SeriesId = 0;
        var call_count: usize = 0;

        fn check(_: ?*anyopaque, op: AccessOp, series_id: types.SeriesId) anyerror!void {
            call_count += 1;
            last_op = op;
            last_series_id = series_id;
        }

        fn reset() void {
            call_count = 0;
            last_series_id = 0;
        }
    };
    Trace.reset();

    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = std.Io.Threaded.global_single_threaded.io();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);

    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    var engine = try Engine.init(allocator, .{
        .data_dir = data_dir,
        .max_memtable_points = 100,
        .access_controller = .{ .ctx = null, .check = Trace.check },
    }, &pool);
    defer engine.deinit();

    const series: types.SeriesId = 0xDEADBEEF_CAFE_1234;
    try engine.appendPoints(series, &.{.{ .ts = 1, .value = 11 }});
    try std.testing.expectEqual(@as(usize, 1), Trace.call_count);
    try std.testing.expectEqual(AccessOp.append, Trace.last_op);
    try std.testing.expectEqual(series, Trace.last_series_id);

    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    _ = try engine.queryPoints(arena.allocator(), series, 0, 100);
    try std.testing.expectEqual(@as(usize, 2), Trace.call_count);
    try std.testing.expectEqual(AccessOp.query, Trace.last_op);
    try std.testing.expectEqual(series, Trace.last_series_id);
}

test "opaqueSeriesId: deterministic and key-binding (GAP-0002 / SEC-008)" {
    const key_a: [32]u8 = [_]u8{0x11} ** 32;
    const key_b: [32]u8 = [_]u8{0x22} ** 32;

    // 1. Determinism: same inputs produce the same SeriesId.
    const id1 = opaqueSeriesId(42, 7, key_a);
    const id2 = opaqueSeriesId(42, 7, key_a);
    try std.testing.expectEqual(id1, id2);

    // 2. Key binding: different keys produce different SeriesIds
    //    even though (tenant, app_key) are identical. This is the
    //    "without the key you cannot enumerate" guarantee.
    const id3 = opaqueSeriesId(42, 7, key_b);
    try std.testing.expect(id1 != id3);

    // 3. Input separation: distinct (tenant, app_key) tuples
    //    produce distinct IDs (HMAC's PRF property).
    const id4 = opaqueSeriesId(43, 7, key_a);
    const id5 = opaqueSeriesId(42, 8, key_a);
    try std.testing.expect(id1 != id4);
    try std.testing.expect(id1 != id5);
    try std.testing.expect(id4 != id5);

    // 4. Not the identity function — caller-side input is not
    //    leaked as-is into the SeriesId.
    try std.testing.expect(id1 != @as(types.SeriesId, 42));
}

test "opaqueSeriesId: round-trips through Engine append/query (GAP-0002)" {
    // Sanity check: a SeriesId derived from opaqueSeriesId is a
    // perfectly ordinary u128 from the engine's perspective. The
    // append/query lifecycle does not depend on any structure
    // beyond u128 equality.
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = std.Io.Threaded.global_single_threaded.io();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);

    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    var engine = try Engine.init(allocator, .{
        .data_dir = data_dir,
        .max_memtable_points = 100,
    }, &pool);
    defer engine.deinit();

    const key: [32]u8 = [_]u8{0x42} ** 32;
    const series = opaqueSeriesId(1000, 1, key);

    try engine.appendPoints(series, &.{
        .{ .ts = 1, .value = 11 },
        .{ .ts = 2, .value = 22 },
    });

    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    var it = try engine.queryPoints(arena.allocator(), series, 0, 100);
    var count: usize = 0;
    while (it.next()) |_| count += 1;
    try std.testing.expectEqual(@as(usize, 2), count);

    // Different tenant under the same key derives a different
    // SeriesId — the query returns no points (no enumeration).
    const other_series = opaqueSeriesId(1001, 1, key);
    var arena2 = std.heap.ArenaAllocator.init(allocator);
    defer arena2.deinit();
    var it2 = try engine.queryPoints(arena2.allocator(), other_series, 0, 100);
    try std.testing.expect(it2.next() == null);
}

test "Engine: cross-segment OoO write reconciled by compaction (GAP-0010)" {
    // End-to-end demonstration of permissive OoO mode:
    //
    //   1. Write monotonic points (ts=100, 200, 300), flush — L0
    //      segment.
    //   2. Compact L0 → L1 so the engine's "newest disk segment"
    //      is at L1.
    //   3. Write an OoO point (ts=150) that falls INSIDE the L1
    //      segment's [100..300] range. This is the cross-segment
    //      OoO case the gap describes.
    //   4. Flush — produces a new L0 segment that overlaps L1.
    //   5. compactAll → overlap-aware merge folds both segments
    //      into a single reconciled L1 segment.
    //   6. Query returns all 4 points in correct order.
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = std.Io.Threaded.global_single_threaded.io();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);

    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    var engine = try Engine.init(allocator, .{
        .data_dir = data_dir,
        .max_memtable_points = 100,
        // permissive default
    }, &pool);
    defer engine.deinit();

    // Phase 1: monotonic batch -> L0.
    try engine.appendPoints(1, &.{
        .{ .ts = 100, .value = 1 },
        .{ .ts = 200, .value = 2 },
        .{ .ts = 300, .value = 3 },
    });
    try engine.flush();
    try std.testing.expectEqual(@as(usize, 1), engine.man.segments.items.len);

    // Phase 2: promote L0 -> L1 so the next flush produces a
    // cross-level overlap, not just adjacent L0 overlap.
    try engine.compactAll();
    var l1_count: usize = 0;
    for (engine.man.segments.items) |seg| if (seg.level == 1) {
        l1_count += 1;
    };
    try std.testing.expectEqual(@as(usize, 1), l1_count);

    // Phase 3: cross-segment OoO write.
    try engine.appendPoints(1, &.{.{ .ts = 150, .value = 99 }});
    try engine.flush();
    try std.testing.expect(engine.man.segments.items.len >= 2);

    // Phase 4: force overlap-aware compaction. Result must be
    // a single segment (the L1 absorbs the overlapping L0).
    try engine.compactAll();

    var post_l0: usize = 0;
    var post_l1: usize = 0;
    for (engine.man.segments.items) |seg| {
        if (seg.level == 0) post_l0 += 1;
        if (seg.level == 1) post_l1 += 1;
    }
    try std.testing.expectEqual(@as(usize, 0), post_l0);
    try std.testing.expectEqual(@as(usize, 1), post_l1);

    // Phase 5: every point must be queryable in correct order.
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    var it = try engine.queryPoints(arena.allocator(), 1, 0, 1_000);
    var observed = std.ArrayList(i64).empty;
    defer observed.deinit(arena.allocator());
    while (it.next()) |pt| try observed.append(arena.allocator(), pt.ts);

    try std.testing.expectEqual(@as(usize, 4), observed.items.len);
    try std.testing.expectEqual(@as(i64, 100), observed.items[0]);
    try std.testing.expectEqual(@as(i64, 150), observed.items[1]);
    try std.testing.expectEqual(@as(i64, 200), observed.items[2]);
    try std.testing.expectEqual(@as(i64, 300), observed.items[3]);
}

test "Engine: cross-segment OoO with same-timestamp collision resolves last-write-wins (GAP-0010)" {
    // Two writers race the same (series_id, ts) but produce
    // different values. The newer write must win — that is the
    // documented dedup semantics under cross-segment OoO.
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = std.Io.Threaded.global_single_threaded.io();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);

    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    var engine = try Engine.init(allocator, .{
        .data_dir = data_dir,
        .max_memtable_points = 100,
    }, &pool);
    defer engine.deinit();

    // Older segment claims (ts=100, value=1).
    try engine.appendPoints(7, &.{.{ .ts = 100, .value = 1 }});
    try engine.flush();
    try engine.compactAll();

    // Newer segment writes (ts=100, value=999). This is the
    // overlap case: same ts as a sealed L1 segment.
    try engine.appendPoints(7, &.{.{ .ts = 100, .value = 999 }});
    try engine.flush();

    try engine.compactAll();

    // The query MUST yield exactly one point at ts=100 with the
    // newer value. Two points would mean dedup failed; the older
    // value would mean tie-break direction is reversed.
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    var it = try engine.queryPoints(arena.allocator(), 7, 0, 1_000);
    var count: usize = 0;
    var last_value: i64 = 0;
    while (it.next()) |pt| {
        count += 1;
        last_value = pt.value;
    }
    try std.testing.expectEqual(@as(usize, 1), count);
    try std.testing.expectEqual(@as(i64, 999), last_value);
}

test "Engine: strict OoO mode rejects out-of-order point (GAP-0010)" {
    // allow_cross_segment_ooo = false: any point whose ts falls
    // before the running per-series watermark must be rejected,
    // with no on-disk or in-memory state change.
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = std.Io.Threaded.global_single_threaded.io();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);

    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    var engine = try Engine.init(allocator, .{
        .data_dir = data_dir,
        .max_memtable_points = 100,
        .allow_cross_segment_ooo = false,
    }, &pool);
    defer engine.deinit();

    try engine.appendPoints(1, &.{
        .{ .ts = 100, .value = 1 },
        .{ .ts = 200, .value = 2 },
    });

    // OoO arrival.
    try std.testing.expectError(
        error.OutOfOrderTimestamp,
        engine.appendPoints(1, &.{.{ .ts = 150, .value = 99 }}),
    );

    // The rejected batch left no trace. Two points present, both
    // monotonic, no watermark drift.
    const stats = engine.stats();
    try std.testing.expectEqual(@as(u64, 1), stats.append_count);
    try std.testing.expectEqual(@as(u64, 2), stats.append_points);

    // Monotonic continuation still works.
    try engine.appendPoints(1, &.{.{ .ts = 300, .value = 3 }});
}

test "Engine: pruneExpired returns 0 when retention disabled" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = std.Io.Threaded.global_single_threaded.io();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);

    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    var engine = try Engine.init(allocator, .{
        .data_dir = data_dir,
        .max_memtable_points = 10,
    }, &pool);
    defer engine.deinit();

    const pts = [_]types.Point{.{ .ts = 1, .value = 1 }};
    try engine.appendPoints(1, &pts);
    try engine.flush();

    // No retention configured: pruneExpired must be a no-op.
    try std.testing.expectEqual(@as(u32, 0), try engine.pruneExpired());
    try std.testing.expect(engine.man.segments.items.len >= 1);
}

test "Engine: pruneExpired removes segments older than the cutoff" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = std.Io.Threaded.global_single_threaded.io();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);

    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    // Use the deterministic "now" override so the test is hermetic.
    // Retention: 1000 ms. Now = 10000. Anything with max_ts < 9000 is doomed.
    var engine = try Engine.init(allocator, .{
        .data_dir = data_dir,
        .max_memtable_points = 10,
        .retention_max_age_ms = 1000,
        .retention_now_override = 10_000,
    }, &pool);
    defer engine.deinit();

    // Produce two segments: one all-old, one all-new.
    try engine.appendPoints(1, &.{ .{ .ts = 100, .value = 1 }, .{ .ts = 200, .value = 2 } });
    try engine.flush();
    try engine.appendPoints(1, &.{ .{ .ts = 9_500, .value = 3 }, .{ .ts = 9_700, .value = 4 } });
    try engine.flush();

    try std.testing.expectEqual(@as(usize, 2), engine.man.segments.items.len);

    const removed = try engine.pruneExpired();
    try std.testing.expectEqual(@as(u32, 1), removed);
    try std.testing.expectEqual(@as(usize, 1), engine.man.segments.items.len);

    // The surviving segment must be the one whose points are inside
    // the retention window.
    try std.testing.expect(engine.man.segments.items[0].max_ts >= 9_000);

    // Query: only the recent points must come back.
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    var it = try engine.queryPoints(arena.allocator(), 1, 0, std.math.maxInt(i64));
    var count: usize = 0;
    while (it.next()) |pt| {
        try std.testing.expect(pt.ts >= 9_000);
        count += 1;
    }
    try std.testing.expectEqual(@as(usize, 2), count);
}

test "SegmentReaderCache: acquire returns the same reader on hit (P-IO-001)" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = std.Io.Threaded.global_single_threaded.io();
    const base = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(base);
    const path = try std.fmt.allocPrint(allocator, "{s}/test.tsseg", .{base});
    defer allocator.free(path);

    {
        var w = try segment.SegmentWriter.init(allocator, path);
        defer w.deinit();
        try w.writeBlock(1, &.{.{ .ts = 1, .value = 1 }});
        try w.sync();
    }

    var cache = SegmentReaderCache.init(allocator, 8);
    defer cache.deinit();

    const a = try cache.acquire(io, 42, path, null, 0);
    const b = try cache.acquire(io, 42, path, null, 0);
    // Same pointer = same cached reader; no double-open.
    try std.testing.expectEqual(@intFromPtr(a), @intFromPtr(b));
    cache.release(io, 42);
    cache.release(io, 42);
}

test "SegmentReaderCache: a borrowed reader stays in place while others are added" {
    const allocator = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(dir);
    const path = try segment.segmentPath(allocator, dir, 1);
    defer allocator.free(path);
    {
        var w = try segment.SegmentWriter.init(allocator, path);
        defer w.deinit();
        try w.writeBlock(1, &.{.{ .ts = 1, .value = 1 }});
        try w.sync();
    }
    var cache = SegmentReaderCache.init(allocator, 4);
    defer cache.deinit();
    const borrowed = try cache.acquire(io, 1, path, null, 0);
    // More than the capacity: the map grows and the idle ones are evicted.
    for (2..100) |id| {
        _ = try cache.acquire(io, id, path, null, 0);
        if (id % 2 == 0) cache.release(io, id);
    }
    try std.testing.expectEqual(borrowed, try cache.acquire(io, 1, path, null, 0));
    cache.invalidate(io, 1);
    try std.testing.expect(borrowed.findSeries(1) != null);
    cache.release(io, 1);
    cache.release(io, 1);
    try std.testing.expectEqual(null, cache.entries.get(1));
}

test "SegmentReaderCache: no allocation failure leaks" {
    const Case = struct {
        fn run(allocator: Allocator, path: []const u8) !void {
            const io = std.Io.Threaded.global_single_threaded.io();
            var cache = SegmentReaderCache.init(allocator, 1);
            defer cache.deinit();
            for (1..4) |id| {
                _ = try cache.acquire(io, id, path, null, 0);
                if (id != 2) cache.release(io, id);
            }
        }
    };
    const allocator = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(dir);
    const path = try segment.segmentPath(allocator, dir, 1);
    defer allocator.free(path);
    {
        var w = try segment.SegmentWriter.init(allocator, path);
        defer w.deinit();
        try w.writeBlock(1, &.{.{ .ts = 1, .value = 1 }});
        try w.sync();
    }
    try std.testing.checkAllAllocationFailures(allocator, Case.run, .{path});
}

test "SegmentReaderCache: invalidate closes the entry" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = std.Io.Threaded.global_single_threaded.io();
    const base = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(base);
    const path = try std.fmt.allocPrint(allocator, "{s}/test.tsseg", .{base});
    defer allocator.free(path);

    {
        var w = try segment.SegmentWriter.init(allocator, path);
        defer w.deinit();
        try w.writeBlock(1, &.{.{ .ts = 1, .value = 1 }});
        try w.sync();
    }

    var cache = SegmentReaderCache.init(allocator, 8);
    defer cache.deinit();

    _ = try cache.acquire(io, 7, path, null, 0);
    cache.release(io, 7);
    try std.testing.expectEqual(@as(u32, 1), cache.entries.count());

    cache.invalidate(io, 7);
    try std.testing.expectEqual(@as(u32, 0), cache.entries.count());
}

test "SegmentReaderCache: invalidate defers close for borrowed entries" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = std.Io.Threaded.global_single_threaded.io();
    const base = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(base);
    const path = try std.fmt.allocPrint(allocator, "{s}/test.tsseg", .{base});
    defer allocator.free(path);

    {
        var w = try segment.SegmentWriter.init(allocator, path);
        defer w.deinit();
        try w.writeBlock(1, &.{.{ .ts = 1, .value = 1 }});
        try w.sync();
    }

    var cache = SegmentReaderCache.init(allocator, 8);
    defer cache.deinit();

    _ = try cache.acquire(io, 7, path, null, 0);
    // Don't release yet — borrowed.
    cache.invalidate(io, 7);
    // Entry must still be present (deferred close).
    try std.testing.expectEqual(@as(u32, 1), cache.entries.count());
    cache.release(io, 7);
}

test "Engine: TDE — manifest is encrypted (TSMNF002) when key is set (GAP-0001)" {
    // Post-Phase-G the engine's manifest persistence is also under
    // AES-256-GCM. We assert the on-disk magic to prove the
    // encrypted wrapper actually wraps; if a regression flipped the
    // path back to plaintext we would see the TSMNFS01 magic here
    // and the test would fail before reaching the decrypt-roundtrip
    // body.
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = std.Io.Threaded.global_single_threaded.io();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);

    const key: [32]u8 = [_]u8{0x77} ** 32;
    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    {
        var eng = try Engine.init(allocator, .{
            .data_dir = data_dir,
            .max_memtable_points = 100,
            .encryption_key = key,
        }, &pool);
        defer eng.deinit();
        try eng.appendPoints(1, &.{.{ .ts = 1, .value = 1 }});
        try eng.sync();
    }

    // Locate whichever slot file is on disk and inspect its magic.
    // We try both .a and .b since the parity-driven save() picks one.
    var found_v2_magic = false;
    for ([_][]const u8{ "manifest.a", "manifest.b" }) |name| {
        const mf_path = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ data_dir, name });
        defer allocator.free(mf_path);
        const f = std.Io.Dir.cwd().openFile(io, mf_path, .{}) catch continue;
        defer f.close(io);
        var magic_buf: [8]u8 = undefined;
        const n = try f.readPositionalAll(io, &magic_buf, 0);
        if (n == 8 and std.mem.eql(u8, &magic_buf, &manifest.MANIFEST_MAGIC_V2)) {
            found_v2_magic = true;
            break;
        }
    }
    try std.testing.expect(found_v2_magic);
}

test "Engine: TDE end-to-end — write encrypted, reopen with same key, query (GAP-0001)" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = std.Io.Threaded.global_single_threaded.io();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);

    const key: [32]u8 = [_]u8{0x42} ** 32;

    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    // Phase 1: write some data with a key and flush so a v3 segment hits disk.
    {
        var eng = try Engine.init(allocator, .{
            .data_dir = data_dir,
            .max_memtable_points = 100,
            .encryption_key = key,
        }, &pool);
        defer eng.deinit();

        try eng.appendPoints(1, &.{
            .{ .ts = 1, .value = 11 },
            .{ .ts = 2, .value = 22 },
            .{ .ts = 3, .value = 33 },
        });
        try eng.flush();
        try std.testing.expect(eng.man.segments.items.len >= 1);
    }

    // Phase 2: reopen with the SAME key and query.
    {
        var eng = try Engine.init(allocator, .{
            .data_dir = data_dir,
            .max_memtable_points = 100,
            .encryption_key = key,
        }, &pool);
        defer eng.deinit();

        var arena = std.heap.ArenaAllocator.init(allocator);
        defer arena.deinit();
        var it = try eng.queryPoints(arena.allocator(), 1, 0, 1000);
        var count: usize = 0;
        while (it.next()) |_| count += 1;
        try std.testing.expectEqual(@as(usize, 3), count);
    }
}

test "Engine: TDE — reopening encrypted segments with wrong key surfaces DecryptionFailed (GAP-0001)" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = std.Io.Threaded.global_single_threaded.io();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);

    const key_a: [32]u8 = [_]u8{0xAA} ** 32;
    const key_b: [32]u8 = [_]u8{0xBB} ** 32;

    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    {
        var eng = try Engine.init(allocator, .{
            .data_dir = data_dir,
            .max_memtable_points = 100,
            .encryption_key = key_a,
        }, &pool);
        defer eng.deinit();
        try eng.appendPoints(1, &.{.{ .ts = 1, .value = 1 }});
        try eng.flush();
    }

    // Reopen with the wrong key. Post-Manifest-TDE this fails at
    // open time (manifest decryption layer) rather than at query
    // time (segment decryption layer). The earlier failure point
    // is strictly safer — an attacker without the key cannot even
    // bring the engine up to attempt a query.
    try std.testing.expectError(error.DecryptionFailed, Engine.init(allocator, .{
        .data_dir = data_dir,
        .max_memtable_points = 100,
        .encryption_key = key_b,
    }, &pool));
}

test "Engine: per_call durability mode survives crash without explicit sync (P-IO-002)" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = std.Io.Threaded.global_single_threaded.io();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);

    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    // Phase 1: write in per_call mode, close WITHOUT calling sync().
    // The per_call contract is "every appendPoints fsyncs on return"
    // — so a subsequent reopen must see the data even though sync()
    // was never explicitly invoked.
    {
        var eng = try Engine.init(allocator, .{
            .data_dir = data_dir,
            .max_memtable_points = 1_000_000,
            .durability_mode = .per_call,
        }, &pool);
        defer eng.deinit();

        try eng.appendPoints(1, &.{ .{ .ts = 1, .value = 11 }, .{ .ts = 2, .value = 22 } });
        // NOTE: NO eng.sync() call. per_call mode promises durability
        // already happened inside appendPoints.
    }

    // Phase 2: reopen and check that both points were replayed.
    var eng2 = try Engine.init(allocator, .{
        .data_dir = data_dir,
        .max_memtable_points = 1_000_000,
        .durability_mode = .per_call,
    }, &pool);
    defer eng2.deinit();

    try std.testing.expectEqual(@as(usize, 2), eng2.active_mem.load(.acquire).point_count.load(.acquire));
}

test "Engine: batch durability mode background syncer drains the WAL (P-IO-002)" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = std.Io.Threaded.global_single_threaded.io();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);

    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    var eng = try Engine.init(allocator, .{
        .data_dir = data_dir,
        .max_memtable_points = 1_000_000,
        .durability_mode = .batch,
        // Short interval so the test does not sit on the CI clock.
        .wal_sync_interval_ms = 10,
    }, &pool);
    defer eng.deinit();

    try eng.startBackgroundSyncer();
    // The syncer thread is running by the time startBackgroundSyncer
    // returns — Thread.spawn does not race the callee.
    try std.testing.expect(eng.syncer_thread != null);

    try eng.appendPoints(1, &.{.{ .ts = 1, .value = 1 }});
    // Wait long enough for the syncer to have tripped at least once.
    std.Io.sleep(io, .{ .nanoseconds = 50 * std.time.ns_per_ms }, .awake) catch {};

    // Force an explicit sync as well to demonstrate the two paths
    // don't interfere. deinit() will join the syncer.
    try eng.sync();
}

test "Engine: idle batch syncer does not fdatasync an unchanged WAL (SONNY-6634)" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = std.Io.Threaded.global_single_threaded.io();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);

    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    var eng = try Engine.init(allocator, .{
        .data_dir = data_dir,
        .max_memtable_points = 1_000_000,
        .durability_mode = .batch,
        .wal_sync_interval_ms = 5,
    }, &pool);
    defer eng.deinit();

    try eng.startBackgroundSyncer();
    const idle_ns = 100 * std.time.ns_per_ms;

    // The first tick syncs whatever the open recovered (at most one fdatasync).
    try waitForSyncCount(&eng, 1);

    // About 20 more ticks with nothing written: no further fdatasync.
    std.Io.sleep(io, .{ .nanoseconds = idle_ns }, .awake) catch {};
    try std.testing.expectEqual(@as(u64, 1), eng.wal.syncCount());

    // A write is still made durable by the next tick.
    try eng.appendPoints(1, &.{.{ .ts = 1, .value = 1 }});
    try waitForSyncCount(&eng, 2);

    // Idle again: the count stays put.
    std.Io.sleep(io, .{ .nanoseconds = idle_ns }, .awake) catch {};
    try std.testing.expectEqual(@as(u64, 2), eng.wal.syncCount());
}

/// Poll (up to 5 s) until the WAL has been synced `want` times, then
/// assert it was synced exactly that many times.
fn waitForSyncCount(eng: *Engine, want: u64) !void {
    const io = std.Io.Threaded.global_single_threaded.io();
    var waited_ms: u32 = 0;
    while (eng.wal.syncCount() < want and waited_ms < 5_000) : (waited_ms += 5) {
        std.Io.sleep(io, .{ .nanoseconds = 5 * std.time.ns_per_ms }, .awake) catch {};
    }
    try std.testing.expectEqual(want, eng.wal.syncCount());
}

test "Engine: stats counters increment on append, query, flush, compaction (P-OBS-001)" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = std.Io.Threaded.global_single_threaded.io();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);

    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    var engine = try Engine.init(allocator, .{
        .data_dir = data_dir,
        .max_memtable_points = 2,
    }, &pool);
    defer engine.deinit();

    // Baseline: every counter starts at zero on a fresh engine.
    {
        const s = engine.stats();
        try std.testing.expectEqual(@as(u64, 0), s.append_count);
        try std.testing.expectEqual(@as(u64, 0), s.append_points);
        try std.testing.expectEqual(@as(u64, 0), s.append_total_ns);
        try std.testing.expectEqual(@as(u64, 0), s.query_count);
        try std.testing.expectEqual(@as(u64, 0), s.query_points_returned);
        try std.testing.expectEqual(@as(u64, 0), s.query_total_ns);
        try std.testing.expectEqual(@as(u64, 0), s.flush_count);
        try std.testing.expectEqual(@as(u64, 0), s.flush_total_ns);
        try std.testing.expectEqual(@as(u64, 0), s.compaction_count);
        try std.testing.expectEqual(@as(u64, 0), s.compaction_total_ns);
        try std.testing.expectEqual(@as(u64, 0), s.wal_records_dropped);
        try std.testing.expectEqual(@as(u64, 0), s.segment_integrity_failures);
    }

    // Two append batches (3 + 2 = 5 points). max_memtable_points = 2,
    // so the first batch alone trips the flush threshold.
    try engine.appendPoints(1, &.{
        .{ .ts = 1, .value = 1 },
        .{ .ts = 2, .value = 2 },
        .{ .ts = 3, .value = 3 },
    });
    try engine.appendPoints(1, &.{ .{ .ts = 4, .value = 4 }, .{ .ts = 5, .value = 5 } });
    try engine.flush();

    {
        const s = engine.stats();
        try std.testing.expectEqual(@as(u64, 2), s.append_count);
        try std.testing.expectEqual(@as(u64, 5), s.append_points);
        try std.testing.expect(s.append_total_ns > 0);
        try std.testing.expect(s.flush_count >= 1);
        try std.testing.expect(s.flush_total_ns > 0);
    }

    // Query: expect both count and points_returned to bump.
    {
        var arena = std.heap.ArenaAllocator.init(allocator);
        defer arena.deinit();
        var it = try engine.queryPoints(arena.allocator(), 1, 0, 100);
        var n: usize = 0;
        while (it.next()) |_| n += 1;
        try std.testing.expect(n >= 1);

        const s = engine.stats();
        try std.testing.expectEqual(@as(u64, 1), s.query_count);
        try std.testing.expect(s.query_points_returned >= @as(u64, n));
        try std.testing.expect(s.query_total_ns > 0);
    }

    // Force a compaction: drive enough flushes to surface an L0 fold,
    // then call compactAll.
    try engine.appendPoints(2, &.{ .{ .ts = 10, .value = 10 }, .{ .ts = 11, .value = 11 } });
    try engine.flush();
    try engine.compactAll();
    {
        const s = engine.stats();
        try std.testing.expect(s.compaction_count >= 1);
        try std.testing.expect(s.compaction_total_ns > 0);
    }
}

test "Engine: stats() returns a value snapshot (no aliasing) (P-OBS-001)" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = std.Io.Threaded.global_single_threaded.io();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);

    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    var engine = try Engine.init(allocator, .{ .data_dir = data_dir }, &pool);
    defer engine.deinit();

    const snap_before = engine.stats();
    try engine.appendPoints(1, &.{.{ .ts = 1, .value = 1 }});
    const snap_after = engine.stats();

    // Snapshot semantics: snap_before was captured BEFORE the
    // append and must remain at zero counts even after the call.
    try std.testing.expectEqual(@as(u64, 0), snap_before.append_count);
    try std.testing.expectEqual(@as(u64, 1), snap_after.append_count);
    try std.testing.expectEqual(@as(u64, 1), snap_after.append_points);
}

test "Engine: pruneExpired keeps straddling segments untouched" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = std.Io.Threaded.global_single_threaded.io();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);

    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    // Cutoff = 10_000 - 1_000 = 9_000.
    var engine = try Engine.init(allocator, .{
        .data_dir = data_dir,
        .max_memtable_points = 10,
        .retention_max_age_ms = 1000,
        .retention_now_override = 10_000,
    }, &pool);
    defer engine.deinit();

    // Single segment with both old (ts=100) and new (ts=9_500) points.
    try engine.appendPoints(1, &.{
        .{ .ts = 100, .value = 1 },
        .{ .ts = 9_500, .value = 2 },
    });
    try engine.flush();

    try std.testing.expectEqual(@as(usize, 1), engine.man.segments.items.len);

    // max_ts (9_500) > cutoff (9_000), so the segment is kept.
    const removed = try engine.pruneExpired();
    try std.testing.expectEqual(@as(u32, 0), removed);
    try std.testing.expectEqual(@as(usize, 1), engine.man.segments.items.len);
}

test "FIPS-0006b: opaqueSeriesId is a deterministic keyed HMAC-SHA256 PRF (seam-routed)" {
    const key = [_]u8{0x66} ** 32;
    const a = opaqueSeriesId(1, 2, key);
    const b = opaqueSeriesId(1, 2, key);
    const c = opaqueSeriesId(1, 3, key);
    try std.testing.expectEqual(a, b); // deterministic
    try std.testing.expect(a != c); // distinct inputs -> distinct ids
}

// Pause a real query while decoding its first segment, before later segment
// readers have been acquired. This makes the retirement race reproducible.
const QueryRetirementFixture = struct {
    engine: *Engine,
    backing: Allocator,
    paused: std.Io.Semaphore = .{},
    resume_query: std.Io.Semaphore = .{},
    did_pause: bool = false,
    query_error: ?anyerror = null,
    query_done: std.atomic.Value(bool) = .init(false),
    retirement_error: ?anyerror = null,
    retired: std.atomic.Value(bool) = .init(false),
    prune: bool,
    count: usize = 0,

    fn allocator(self: *@This()) Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = Allocator.noResize, .remap = Allocator.noRemap, .free = free } };
    }

    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        if (!self.did_pause) {
            self.engine.reader_cache.mu.lockUncancelable(self.engine.io);
            const has_reader = self.engine.reader_cache.entries.count() > 0;
            self.engine.reader_cache.mu.unlock(self.engine.io);
            if (has_reader) {
                self.did_pause = true;
                self.paused.post(self.engine.io);
                self.resume_query.waitUncancelable(self.engine.io);
            }
        }
        return self.backing.rawAlloc(len, alignment, ret_addr);
    }

    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        self.backing.rawFree(memory, alignment, ret_addr);
    }

    fn query(self: *@This()) void {
        defer self.query_done.store(true, .release);
        // Also wake the test if setup failed before the first decoded block.
        defer if (!self.did_pause) self.paused.post(self.engine.io);
        var it = self.engine.queryPoints(self.allocator(), 7, 0, 100) catch |err| {
            self.query_error = err;
            return;
        };
        while (it.next()) |_| self.count += 1;
    }

    fn retire(self: *@This()) void {
        defer self.retired.store(true, .release);
        if (self.prune) {
            _ = self.engine.pruneExpired() catch |err| {
                self.retirement_error = err;
                return;
            };
        } else {
            self.engine.compactAll() catch |err| {
                self.retirement_error = err;
            };
        }
    }
};

fn testQueryDuringRetirement(prune: bool) !void {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = std.testing.io;
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);
    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 2 });
    defer pool.deinit();
    var engine = try Engine.init(allocator, .{
        .data_dir = data_dir,
        .max_memtable_points = 100,
        .retention_max_age_ms = if (prune) 1000 else null,
        .retention_now_override = 10_000,
    }, &pool);
    defer engine.deinit();
    // Three segments stay below the background compaction threshold.
    for (0..3) |i| {
        const base: i64 = @intCast(i * 2);
        try engine.appendPoints(7, &.{ .{ .ts = base, .value = base }, .{ .ts = base + 1, .value = base + 1 } });
        try engine.flush();
    }
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    var fixture = QueryRetirementFixture{ .engine = &engine, .backing = arena.allocator(), .prune = prune };
    const query_thread = try std.Thread.spawn(.{}, QueryRetirementFixture.query, .{&fixture});
    // Always resume before joining, including assertion/error paths.
    defer {
        fixture.resume_query.post(engine.io);
        query_thread.join();
    }
    fixture.paused.waitUncancelable(engine.io);
    if (fixture.query_error) |err| return err;

    const retire_thread = try std.Thread.spawn(.{}, QueryRetirementFixture.retire, .{&fixture});
    defer retire_thread.join();
    // Above join is LIFO: resume the query before allowing it to wait.
    defer fixture.resume_query.post(engine.io);

    // Wait until the real compaction/prune has published its replacement.
    // Publication can proceed while the query retains its old file view.
    var started = std.Io.Clock.awake.now(io).nanoseconds;
    var published = false;
    while (std.Io.Clock.awake.now(io).nanoseconds - started < 5 * std.time.ns_per_s) {
        engine.mu.lockUncancelable(engine.io);
        published = engine.man.segments.items.len != 3;
        engine.mu.unlock(engine.io);
        if (published) break;
        try std.Io.sleep(io, .{ .nanoseconds = std.time.ns_per_ms }, .awake);
    }
    try std.testing.expect(published);
    // The paused query holds only the first reader. Metadata publication must
    // not authorize unlinking the two files it has yet to open.
    try std.Io.sleep(io, .{ .nanoseconds = 100 * std.time.ns_per_ms }, .awake);
    try std.testing.expect(!fixture.retired.load(.acquire));
    fixture.resume_query.post(engine.io);
    // Wait for the query's owned result before assertions without joining twice.
    // Retirement can finish only once queryPoints has completed decoding.
    started = std.Io.Clock.awake.now(io).nanoseconds;
    while ((!fixture.retired.load(.acquire) or !fixture.query_done.load(.acquire)) and std.Io.Clock.awake.now(io).nanoseconds - started < 5 * std.time.ns_per_s) {
        try std.Io.sleep(io, .{ .nanoseconds = std.time.ns_per_ms }, .awake);
    }
    try std.testing.expect(fixture.retired.load(.acquire));
    try std.testing.expect(fixture.query_done.load(.acquire));
    if (fixture.retirement_error) |err| return err;
    if (fixture.query_error) |err| return err;
    try std.testing.expectEqual(@as(usize, 6), fixture.count);
}

test "Engine: compaction retains files for a paused query (SONNY-4883)" {
    try testQueryDuringRetirement(false);
}

test "Engine: retention retains files for a paused query (SONNY-4883)" {
    try testQueryDuringRetirement(true);
}

test "Engine: missing query segment is an error, not an empty result (SONNY-4883)" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = std.testing.io;
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);
    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();
    var engine = try Engine.init(allocator, .{ .data_dir = data_dir, .max_memtable_points = 100 }, &pool);
    defer engine.deinit();
    try engine.appendPoints(7, &.{.{ .ts = 1, .value = 2 }});
    try engine.flush();
    const path = try segment.segmentPath(allocator, data_dir, engine.man.segments.items[0].id);
    defer allocator.free(path);
    try std.Io.Dir.cwd().deleteFile(io, path);
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    try std.testing.expectError(error.FileNotFound, engine.queryPoints(arena.allocator(), 7, 0, 100));
}

fn waitForCompactions(engine: *Engine, count: u64) !void {
    const io = std.testing.io;
    var tries: usize = 0;
    while (engine.counters.compaction_count.load(.acquire) < count) : (tries += 1) {
        if (tries == 1000) return error.CompactionDidNotRun;
        try std.Io.sleep(io, .{ .nanoseconds = 5 * std.time.ns_per_ms }, .awake);
    }
}

fn segmentFiles(dir: std.testing.TmpDir) !usize {
    const io = std.testing.io;
    var open = try dir.dir.openDir(io, ".", .{ .iterate = true });
    defer open.close(io);
    var it = open.iterate();
    var n: usize = 0;
    while (try it.next(io)) |entry| n += @intFromBool(std.mem.endsWith(u8, entry.name, ".tsseg"));
    return n;
}

fn flushOne(engine: *Engine, series: types.SeriesId, ts: i64) !void {
    try engine.appendPoints(series, &.{ .{ .ts = ts, .value = 1 }, .{ .ts = ts + 1, .value = 2 } });
    try engine.flush();
}

fn damagedSegment(key: ?[32]u8) !void {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = std.testing.io;
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);

    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    var storage = try Engine.init(allocator, .{ .data_dir = data_dir, .encryption_key = key }, &pool);
    defer storage.deinit();
    const engine = &storage;

    try flushOne(engine, 1, 1);
    const damaged_id = engine.man.segments.items[0].id;
    const damaged_path = try segment.segmentPath(allocator, data_dir, damaged_id);
    defer allocator.free(damaged_path);
    {
        const file = try std.Io.Dir.cwd().openFile(io, damaged_path, .{ .mode = .read_write });
        defer file.close(io);
        // Encrypted: the header's count, which the tag does not cover, so
        // that the decode fails. Plaintext: the same, which the CRC covers.
        try file.writePositionalAll(io, &.{ 0, 1, 0, 0 }, 8 + 32);
    }
    try flushOne(engine, 2, 10);

    // The merge leaves the damaged segment out, reports it, and merges the
    // rest.
    try flushOne(engine, 2, 20);
    try engine.compactAll();
    try std.testing.expectEqual(@as(u64, 1), engine.counters.segment_integrity_failures.load(.acquire));
    try std.testing.expectEqual(@as(u64, 1), engine.stats().segments_set_aside);
    try std.testing.expectEqual(@as(usize, 2), engine.man.segments.items.len);
    try std.testing.expectEqual(damaged_id, engine.man.segments.items[0].id);
    try std.testing.expectEqual(@as(usize, 2), try segmentFiles(tmp));
    try std.Io.Dir.cwd().access(io, damaged_path, .{});

    // Ingest goes on.
    try flushOne(engine, 2, 100);
}

test "Engine: a damaged segment keeps its files and does not stop other compactions" {
    try damagedSegment(null);
}

fn expectSeries(engine: *Engine, id: types.SeriesId) !void {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var it = try engine.queryPoints(arena.allocator(), id, std.math.minInt(i64), std.math.maxInt(i64));
    for ([_]i64{ 1000, 2000 }) |ts| {
        const point = it.next().?;
        try std.testing.expectEqual(ts, point.ts);
        try std.testing.expectEqual(@as(i64, @intCast(id)), point.value);
    }
    try std.testing.expectEqual(@as(?types.Point, null), it.next());
}

test "Engine: encrypted series written by 0.2.27 are read, compacted and reopened" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);

    // Segment 11 of the graph whose id is 05..05, key 07..07, holding the
    // series 1, 2 and 3, as written by 0.2.27.
    var bytes: [533]u8 = undefined;
    _ = try std.fmt.hexToBytes(&bytes, "545353454730303301000000000000000000000000000000e803000000000000d007000000000000020000000100000000000000010000000000000002000000000000000000000000000000010000000000000001000000000000001300000000000000bceaa0c340d89530b68e77ded7bcb3318a21f2422f1f6f1533cfb6502247b9173c1b0fa26873ca21a92f836b26a4f202000000000000000000000000000000e803000000000000d0070000000000000200000002000000000000000200000000000000040000000000000000000000000000000200000000000000020000000000000013000000000000007381efedf6f3adfdc4d45ead1b50684f395a61b940a8b720314e3c4c356c42ce50bd54d40e24c33069c2477188323403000000000000000000000000000000e803000000000000d00700000000000002000000030000000000000003000000000000000600000000000000000000000000000003000000000000000300000000000000130000000000000035d9fcade4313a2ced07b6366cab21051cd867e62d003836964a2e5087fcd35e65e2cf6f0e8463ced648e4e9cbec4d030000000100000000000000000000000000000008000000000000000100000002000000000000000000000000000000930000000000000001000000030000000000000000000000000000001e01000000000000010000007771dd85a9010000000000000a09094745534554");
    const config: EngineConfig = .{ .data_dir = data_dir, .encryption_key = [_]u8{7} ** 32 };

    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();
    // The store as 0.2.27 leaves it after that flush: the segment and a
    // manifest that lists it.
    {
        const path = try segment.segmentPath(allocator, data_dir, 11);
        defer allocator.free(path);
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = &bytes });
        var man = try manifest.Manifest.initWithEncryption(allocator, data_dir, config.encryption_key);
        defer man.deinit();
        man.ts_uuid = [_]u8{5} ** 16;
        man.next_segment_id = 12;
        try man.addSegment(.{ .id = 11, .min_ts = 1000, .max_ts = 2000, .level = 0, .point_count = 6 });
        try man.save();
    }
    {
        var engine = try Engine.init(allocator, config, &pool);
        defer engine.deinit();
        for (1..4) |id| try expectSeries(&engine, id);

        try engine.appendPoints(4, &.{ .{ .ts = 1000, .value = 4 }, .{ .ts = 2000, .value = 4 } });
        try engine.flush();
        try engine.compactAll();
        try std.testing.expectEqual(@as(usize, 1), engine.man.segments.items.len);
        for (1..5) |id| try expectSeries(&engine, id);
    }
    var engine = try Engine.init(allocator, config, &pool);
    defer engine.deinit();
    for (1..5) |id| try expectSeries(&engine, id);
}

test "Engine: a damaged encrypted segment fails compaction without stopping the process" {
    try damagedSegment([_]u8{0x42} ** 32);
}

fn flushAt(engine: *Engine, series: types.SeriesId, value: i64) !void {
    try engine.appendPoints(series, &.{.{ .ts = 10, .value = value }});
    try engine.flush();
}

const PoolGate = struct {
    event: std.Io.Event = .unset,

    fn hold(ctx: *anyopaque, _: *thread_pool.TaskContext) void {
        const self: *PoolGate = @ptrCast(@alignCast(ctx));
        self.event.waitUncancelable(std.testing.io);
    }

    fn open(self: *PoolGate) void {
        self.event.set(std.testing.io);
    }
};

/// The files of `from` as they are now: what a crash at this moment leaves.
fn copyStore(from: std.Io.Dir, to: std.Io.Dir) !void {
    const io = std.testing.io;
    var it = from.iterate();
    while (try it.next(io)) |entry| {
        if (entry.kind != .file) continue;
        try from.copyFile(entry.name, to, entry.name, io, .{});
    }
}

fn waitForFlushWorkers(engine: *Engine) !void {
    const io = std.testing.io;
    for (0..5000) |_| {
        {
            engine.mu.lockUncancelable(io);
            defer engine.mu.unlock(io);
            if (engine.flush_workers_active == 0 and engine.flushes_completed > 0) return;
        }
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    return error.TestTimedOut;
}

/// Each timestamp 0..count of series 1 exactly once, in the store at `data_dir`.
fn expectExactly(data_dir: []const u8, pool: *thread_pool.ThreadPool, count: usize) !void {
    var engine = try Engine.init(std.testing.allocator, .{ .data_dir = data_dir }, pool);
    defer engine.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var it = try engine.queryPoints(arena.allocator(), 1, 0, std.math.maxInt(i64));
    for (0..count) |ts| try std.testing.expectEqual(@as(i64, @intCast(ts)), it.next().?.ts);
    try std.testing.expectEqual(@as(?types.Point, null), it.next());
}

/// `first` points fill the memtable, then `late` more arrive while its flush
/// has not run yet. The store is reopened as a crash leaves it, or after a
/// clean close.
fn appendDuringFlush(first: usize, late: usize, stop: enum { crash, close }) !void {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var crashed = std.testing.tmpDir(.{});
    defer crashed.cleanup();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);
    const crash_dir = try crashed.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(crash_dir);
    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    const points = try allocator.alloc(types.Point, first + late);
    defer allocator.free(points);
    for (points, 0..) |*p, i| p.* = .{ .ts = @intCast(i), .value = 1 };
    {
        var engine = try Engine.init(allocator, .{ .data_dir = data_dir, .max_memtable_points = first }, &pool);
        defer engine.deinit();
        var gate: PoolGate = .{};
        _ = try pool.submit(PoolGate.hold, &gate, .{});
        defer gate.open();
        try engine.appendPoints(1, points[0..first]);
        try engine.appendPoints(1, points[first..]);
        gate.open();
        try waitForFlushWorkers(&engine);
        try std.testing.expectEqual(@as(usize, 1), engine.man.segments.items.len);
        if (stop == .crash) try copyStore(tmp.dir, crashed.dir);
    }
    try expectExactly(if (stop == .crash) crash_dir else data_dir, &pool, first + late);
}

test "Engine: a point appended while a flush runs survives a crash" {
    try appendDuringFlush(4, 1, .crash);
}

test "Engine: a batch appended while a flush runs survives a crash" {
    try appendDuringFlush(2000, 1200, .crash);
}

test "Engine: a point appended while a flush runs survives a clean close" {
    try appendDuringFlush(4, 1, .close);
}

/// Put a directory where each of the next segments would be written, so that
/// every flush fails, or take them away again.
fn blockSegments(dir: std.Io.Dir, from: u64, blocked: bool) !void {
    const io = std.testing.io;
    var buf: [32]u8 = undefined;
    for (from..from + 16) |id| {
        const name = try std.fmt.bufPrint(&buf, "{d}.tsseg", .{id});
        if (blocked) try dir.createDir(io, name, .default_dir) else try dir.deleteDir(io, name);
    }
}

fn waitForBackgroundError(engine: *Engine) !void {
    for (0..5000) |_| {
        if (engine.lastBackgroundError() != null) return;
        try std.testing.io.sleep(.fromMilliseconds(1), .awake);
    }
    return error.TestTimedOut;
}

fn countSeries(engine: *Engine) !usize {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var it = try engine.queryPoints(arena.allocator(), 1, 0, std.math.maxInt(i64));
    var count: usize = 0;
    while (it.next()) |_| count += 1;
    return count;
}

test "Engine: a failed flush keeps its points readable and no later flush passes them" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var crashed = std.testing.tmpDir(.{});
    defer crashed.cleanup();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);
    const crash_dir = try crashed.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(crash_dir);
    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    {
        var engine = try Engine.init(allocator, .{ .data_dir = data_dir, .max_memtable_points = 2 }, &pool);
        defer engine.deinit();
        const first = engine.man.next_segment_id;
        try blockSegments(tmp.dir, first, true);
        try engine.appendPoints(1, &.{ .{ .ts = 0, .value = 1 }, .{ .ts = 1, .value = 1 } });
        try waitForBackgroundError(&engine);
        try std.testing.expectEqual(@as(usize, 2), try countSeries(&engine));
        try engine.appendPoints(1, &.{.{ .ts = 2, .value = 1 }});
        try std.testing.expect(std.meta.isError(engine.flush()));
        try std.testing.expectEqual(@as(usize, 3), try countSeries(&engine));

        try blockSegments(tmp.dir, first, false);
        try engine.flush();
        try std.testing.expectEqual(@as(usize, 3), try countSeries(&engine));
        // The worker truncates the WAL after `flush` has returned.
        try waitForFlushWorkers(&engine);
        try copyStore(tmp.dir, crashed.dir);
    }
    try expectExactly(crash_dir, &pool, 3);
    try expectExactly(data_dir, &pool, 3);
}

test "Engine: appends are refused while a failed flush leaves no room, and close returns" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);
    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    var first: u64 = undefined;
    {
        var engine = try Engine.init(allocator, .{ .data_dir = data_dir, .max_memtable_points = 2 }, &pool);
        defer engine.deinit();
        first = engine.man.next_segment_id;
        try blockSegments(tmp.dir, first, true);
        try engine.appendPoints(1, &.{ .{ .ts = 0, .value = 1 }, .{ .ts = 1, .value = 1 } });
        try waitForBackgroundError(&engine);
        try engine.appendPoints(1, &.{ .{ .ts = 2, .value = 1 }, .{ .ts = 3, .value = 1 } });
        try std.testing.expect(std.meta.isError(engine.appendPoints(1, &.{.{ .ts = 4, .value = 1 }})));
        try std.testing.expectEqual(@as(usize, 4), try countSeries(&engine));
    }
    try blockSegments(tmp.dir, first, false);
    try expectExactly(data_dir, &pool, 4);
}

/// One session on the store: append `ts` to series 1 and close.
fn appendSession(data_dir: []const u8, pool: *thread_pool.ThreadPool, ts: []const i64, flush_after: usize) !void {
    var engine = try Engine.init(std.testing.allocator, .{ .data_dir = data_dir }, pool);
    defer engine.deinit();
    for (ts, 1..) |t, n| {
        try engine.appendPoints(1, &.{.{ .ts = t, .value = 1 }});
        if (n == flush_after) try engine.flush();
    }
    try waitForIdle(&engine);
}

fn waitForIdle(engine: *Engine) !void {
    const io = std.testing.io;
    for (0..5000) |_| {
        {
            engine.mu.lockUncancelable(io);
            defer engine.mu.unlock(io);
            if (engine.flush_workers_active == 0) return;
        }
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    return error.TestTimedOut;
}

test "Engine: a point appended after a reopen and a flush survives the next reopen" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);
    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    try appendSession(data_dir, &pool, &.{ 0, 1, 2 }, 0);
    try appendSession(data_dir, &pool, &.{ 3, 4 }, 1);
    try expectExactly(data_dir, &pool, 5);
}

test "Engine: a log emptied by a flush and left without its sidecar goes on above the checkpoint" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);
    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    try appendSession(data_dir, &pool, &.{ 0, 1 }, 2);
    // What a crash between the compaction and the sidecar write leaves.
    try tmp.dir.deleteFile(io, "ts.wal.ckpt");
    try appendSession(data_dir, &pool, &.{2}, 0);
    try expectExactly(data_dir, &pool, 3);
}

test "Engine: a record numbered below the checkpoint by 0.2.27 is replayed" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);
    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();

    try appendSession(data_dir, &pool, &.{ 0, 1 }, 2);
    {
        var engine = try Engine.init(allocator, .{ .data_dir = data_dir }, &pool);
        defer engine.deinit();
        // 0.2.27 numbered records after a reopen from the manifest
        // checkpoint, below the position the log gave them.
        var payload: [32]u8 = undefined;
        Engine.encodeAppendPointsPayload(&payload, 1, &.{.{ .ts = 2, .value = 1 }});
        var rec = wal_record.WalRecord{ .lsn = engine.man.last_checkpoint_lsn, .record_type = .append_points, .payload = &payload, .checksum = 0 };
        var buf: [128]u8 = undefined;
        const n = try rec.serializeInto(&buf);
        try std.testing.expect(try engine.wal.inner.append(buf[0..n]) > engine.man.last_checkpoint_lsn);
    }
    try expectExactly(data_dir, &pool, 3);
}

/// Two series flushed into one segment, then the second block damaged: the
/// file cut before it, or a bit of the series id in its header changed.
/// Compaction and reads must both fail and the segment must stay.
fn silentDamage(key: ?[32]u8, damage: enum { cut, series_id }) !void {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);
    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();
    const config: EngineConfig = .{ .data_dir = data_dir, .encryption_key = key };

    var segment_id: u64 = undefined;
    var second: types.SeriesId = undefined;
    {
        var engine = try Engine.init(allocator, config, &pool);
        defer engine.deinit();
        try engine.appendPoints(1, &.{.{ .ts = 10, .value = 1 }});
        try flushAt(&engine, 2, 2);
        segment_id = engine.man.segments.items[0].id;
        const path = try segment.segmentPath(allocator, data_dir, segment_id);
        defer allocator.free(path);
        const offset = blk: {
            var reader = try segment.SegmentReader.initWithEncryption(allocator, path, engine.segmentEncryptionContext(segment_id));
            defer reader.deinit();
            var blocks = reader.iterator();
            _ = try blocks.next();
            const block = (try blocks.next()).?;
            second = block.header.series_id;
            break :blk block.header_offset;
        };
        const file = try std.Io.Dir.cwd().openFile(io, path, .{ .mode = .read_write });
        defer file.close(io);
        switch (damage) {
            .cut => try file.setLength(io, offset),
            // Series 1 and 2 become 5 and 6: an id the segment does not index.
            .series_id => try file.writePositionalAll(io, &.{@intCast(second ^ 4)}, offset),
        }
    }

    var engine = try Engine.init(allocator, config, &pool);
    defer engine.deinit();
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    for ([_]types.SeriesId{ second, second ^ 4 }) |id| {
        try std.testing.expectError(error.BlockCorrupted, engine.queryPoints(arena.allocator(), id, 10, 10));
    }
    try engine.compactAll();
    try std.testing.expectEqual(@as(u64, 1), engine.stats().segments_set_aside);
    try std.testing.expectEqual(@as(usize, 1), engine.man.segments.items.len);
    try std.testing.expectEqual(segment_id, engine.man.segments.items[0].id);
}

test "Engine: a segment file cut between blocks is neither read nor compacted" {
    try silentDamage(null, .cut);
    try silentDamage([_]u8{0x42} ** 32, .cut);
}

test "Engine: a changed series id in an encrypted block header is neither read nor compacted" {
    try silentDamage([_]u8{0x42} ** 32, .series_id);
}

test "Engine: a segment that cannot be read is set aside and tried again" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);
    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();
    var engine = try Engine.init(allocator, .{ .data_dir = data_dir }, &pool);
    defer engine.deinit();

    try flushAt(&engine, 1, 1);
    const unread = engine.man.segments.items[0].id;
    var buf: [32]u8 = undefined;
    const name = try std.fmt.bufPrint(&buf, "{d}.tsseg", .{unread});
    const file = try tmp.dir.openFile(io, name, .{});
    defer file.close(io);
    try file.setPermissions(io, .fromMode(0));
    if (tmp.dir.openFile(io, name, .{})) |readable| {
        readable.close(io);
        return error.SkipZigTest;
    } else |_| {}
    try flushAt(&engine, 2, 2);

    for (0..3) |_| try std.testing.expectError(error.AccessDenied, engine.compactAll());
    try engine.compactAll();
    try std.testing.expectEqual(@as(usize, 2), engine.man.segments.items.len);
    const aside = try engine.segmentsSetAside(allocator);
    defer allocator.free(aside);
    try std.testing.expectEqual(@as(usize, 1), aside.len);
    try std.testing.expectEqual(unread, aside[0].segment_id);
    try std.testing.expectEqual(.unreadable, aside[0].reason);
    try std.testing.expectEqual(@as(u64, 1), engine.stats().segments_set_aside);

    try file.setPermissions(io, .fromMode(0o600));
    for (0..40) |_| try flushAt(&engine, 3, 3);
    try waitForCompactions(&engine, 1);
    engine.mu.lockUncancelable(io);
    defer engine.mu.unlock(io);
    while (engine.compaction_running) engine.done_cv.waitUncancelable(io, &engine.mu);
    for (engine.man.segments.items) |seg| try std.testing.expect(seg.id != unread);
    try std.testing.expectEqual(@as(usize, 0), engine.failing_segments.items.len);
}

test "Engine: a segment that cannot be opened is set aside as damaged" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);
    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();
    var engine = try Engine.init(allocator, .{ .data_dir = data_dir }, &pool);
    defer engine.deinit();

    try flushAt(&engine, 1, 1);
    const bad = engine.man.segments.items[0].id;
    var buf: [32]u8 = undefined;
    const name = try std.fmt.bufPrint(&buf, "{d}.tsseg", .{bad});
    {
        const file = try tmp.dir.openFile(io, name, .{ .mode = .read_write });
        defer file.close(io);
        try file.writePositionalAll(io, "not a segment", 0);
    }
    try flushAt(&engine, 2, 2);
    try engine.compactAll();
    try std.testing.expectEqual(@as(usize, 2), engine.man.segments.items.len);
    const aside = try engine.segmentsSetAside(allocator);
    defer allocator.free(aside);
    try std.testing.expectEqual(@as(usize, 1), aside.len);
    try std.testing.expectEqual(bad, aside[0].segment_id);
    try std.testing.expectEqual(.damaged, aside[0].reason);
}

test "Engine: a segment cut inside a block counts as an integrity failure" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);
    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();
    var engine = try Engine.init(allocator, .{ .data_dir = data_dir }, &pool);
    defer engine.deinit();

    try flushAt(&engine, 1, 1);
    var buf: [32]u8 = undefined;
    const name = try std.fmt.bufPrint(&buf, "{d}.tsseg", .{engine.man.segments.items[0].id});
    {
        const file = try tmp.dir.openFile(io, name, .{ .mode = .read_write });
        defer file.close(io);
        try file.setLength(io, segment.SEGMENT_MAGIC.len + segment.BlockHeader.encoded_size + 1);
    }
    for (0..3) |_| try flushAt(&engine, 2, 2);
    try waitForCompactions(&engine, 1);
    try std.testing.expectEqual(@as(u64, 1), engine.stats().segment_integrity_failures);
}

const day: i64 = 86_400_000;

test "Segment: no block written by this version is taken for a long gap" {
    const allocator = std.testing.allocator;
    const sets = [_][]const i64{
        &.{ 0, 1 << 31 },
        &.{ 0, 1000, 999 + (1 << 32), 1999 + (1 << 32) },
        &.{ 0, 1000, 1000 + (1 << 32), 2000 + (1 << 32) },
        &.{ 0, 1000, 1000 + 40 * day, 2000 + 40 * day, 2000 + 80 * day },
        // Written unsorted, which only a direct user of the writer can do.
        &.{ 1 << 32, 0 },
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [128]u8 = undefined;
    const path = try std.fmt.bufPrint(&buf, ".zig-cache/tmp/{s}/new.tsseg", .{&tmp.sub_path});
    {
        var writer = try segment.SegmentWriter.init(allocator, path);
        defer writer.deinit();
        for (sets, 1..) |times, id| {
            var points: [8]types.Point = undefined;
            for (times, 0..) |ts, i| points[i] = .{ .ts = ts, .value = 0 };
            try writer.writeBlock(id, points[0..times.len]);
        }
        try writer.sync();
    }
    var reader = try segment.SegmentReader.init(allocator, path);
    defer reader.deinit();
    var blocks = reader.iterator();
    var seen: [sets.len]usize = @splat(0);
    while (try blocks.next()) |block| {
        const points = try block.decodePoints(allocator);
        defer allocator.free(points);
        const id: usize = @intCast(block.header.series_id - 1);
        for (points, seen[id]..) |p, i| try std.testing.expectEqual(sets[id][i], p.ts);
        seen[id] += points.len;
    }
    for (sets, seen) |times, n| try std.testing.expectEqual(times.len, n);
}

fn zzAppendTwo(engine: *Engine) void {
    engine.appendPoints(2, &.{.{ .ts = 1, .value = 1 }}) catch {};
}

fn zzFlush(engine: *Engine) void {
    engine.flush() catch {};
}

test "Engine: a memtable is not rotated between an append's WAL record and its insert" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);
    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();
    var engine = try Engine.init(allocator, .{ .data_dir = data_dir }, &pool);
    defer engine.deinit();
    try engine.appendPoints(1, &.{.{ .ts = 1, .value = 1 }});
    const mem = engine.active_mem.load(.acquire);
    const lsn = engine.wal.currentLsn();

    // Hold the append after its WAL record.
    for (&mem.shards) |*shard| shard.mu.lockUncancelable(io);
    const append = try std.Thread.spawn(.{}, zzAppendTwo, .{&engine});
    while (engine.wal.currentLsn() == lsn) try io.sleep(.fromMilliseconds(1), .awake);
    const flush = try std.Thread.spawn(.{}, zzFlush, .{&engine});
    try io.sleep(.fromMilliseconds(200), .awake);
    const rotated = engine.active_mem.load(.acquire) != mem;
    for (&mem.shards) |*shard| shard.mu.unlock(io);
    append.join();
    flush.join();
    try std.testing.expect(!rotated);
}

fn expectPoints(engine: *Engine, sid: types.SeriesId, expected: []const types.Point) !void {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var it = try engine.queryPoints(arena.allocator(), sid, std.math.minInt(i64), std.math.maxInt(i64));
    for (expected) |point| try std.testing.expectEqual(@as(?types.Point, point), it.next());
    try std.testing.expectEqual(@as(?types.Point, null), it.next());
}

/// One pass of the L1 compaction, without waiting for its trigger.
fn compactL1Now(engine: *Engine) !void {
    const io = engine.io;
    var inputs = std.ArrayList(manifest.SegmentMeta).empty;
    defer inputs.deinit(std.testing.allocator);
    engine.mu.lockUncancelable(io);
    engine.collectOverlappingInputsLocked(.{ .source_level = 1, .require_source = true }, &inputs) catch |err| {
        engine.mu.unlock(io);
        return err;
    };
    const id = engine.man.getNextSegmentId();
    engine.mu.unlock(io);
    if (inputs.items.len == 0) return;
    try engine.runMergeAndCommit(io, inputs.items, id, 2);
}

test "Engine: the newest write of a timestamp wins, wherever the writes are" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const data_dir = try tmp.dir.realPathFileAlloc(std.testing.io, ".", allocator);
    defer allocator.free(data_dir);
    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();
    const newest3 = [_]types.Point{.{ .ts = 10, .value = 3 }};
    var many: [200]types.Point = undefined;
    for (&many, 0..) |*p, i| p.* = .{ .ts = @intCast(i), .value = -@as(i64, @intCast(i)) };
    {
        var engine = try Engine.init(allocator, .{ .data_dir = data_dir }, &pool);
        defer engine.deinit();
        // One batch, two appends, a segment and the memtable, two segments.
        try engine.appendPoints(1, &.{ .{ .ts = 10, .value = 5 }, .{ .ts = 10, .value = 3 } });
        try engine.appendPoints(2, &.{.{ .ts = 10, .value = 5 }});
        try engine.appendPoints(2, &newest3);
        try engine.appendPoints(3, &.{.{ .ts = 10, .value = 5 }});
        try engine.appendPoints(4, &.{.{ .ts = 10, .value = 5 }});
        for (0..200) |i| try engine.appendPoints(5, &.{.{ .ts = @intCast(199 - i), .value = 1000 }});
        for (many) |p| try engine.appendPoints(5, &.{p});
        try expectPoints(&engine, 1, &newest3);
        try expectPoints(&engine, 2, &newest3);
        try expectPoints(&engine, 5, &many);
        try engine.flush();
        try engine.appendPoints(3, &newest3);
        try engine.appendPoints(4, &newest3);
        try expectPoints(&engine, 3, &newest3);
    }
    {
        var engine = try Engine.init(allocator, .{ .data_dir = data_dir }, &pool);
        defer engine.deinit();
        for (1..5) |sid| try expectPoints(&engine, sid, &newest3);
        try engine.flush();
        for (1..5) |sid| try expectPoints(&engine, sid, &newest3);
        try engine.compactAll();
        for (1..5) |sid| try expectPoints(&engine, sid, &newest3);
        try expectPoints(&engine, 5, &many);
    }
}

test "Engine: an append reaches the WAL and the memtable in one order per series" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);
    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();
    var engine = try Engine.init(allocator, .{ .data_dir = data_dir }, &pool);
    defer engine.deinit();
    const mem = engine.active_mem.load(.acquire);
    const lsn = engine.wal.currentLsn();

    for (&mem.shards) |*shard| shard.mu.lockUncancelable(io);
    const first = try std.Thread.spawn(.{}, zzAppendTwo, .{&engine});
    while (engine.wal.currentLsn() == lsn) try io.sleep(.fromMilliseconds(1), .awake);
    const logged = engine.wal.currentLsn();
    const second = try std.Thread.spawn(.{}, zzAppendTwo, .{&engine});
    try io.sleep(.fromMilliseconds(200), .awake);
    const overtook = engine.wal.currentLsn() != logged;
    for (&mem.shards) |*shard| shard.mu.unlock(io);
    first.join();
    second.join();
    try std.testing.expect(!overtook);
}

test "Engine: a compaction of L1 does not outrank newer points in L0" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const data_dir = try tmp.dir.realPathFileAlloc(std.testing.io, ".", allocator);
    defer allocator.free(data_dir);
    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();
    var engine = try Engine.init(allocator, .{ .data_dir = data_dir }, &pool);
    defer engine.deinit();
    try engine.appendPoints(1, &.{.{ .ts = 10, .value = 5 }});
    try engine.flush();
    try engine.compactAll();
    try engine.appendPoints(1, &.{.{ .ts = 10, .value = 3 }});
    try engine.flush();
    try compactL1Now(&engine);
    try expectPoints(&engine, 1, &.{.{ .ts = 10, .value = 3 }});
}

test "Engine: compaction around a segment set aside keeps the newer points on top" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const data_dir = try tmp.dir.realPathFileAlloc(std.testing.io, ".", allocator);
    defer allocator.free(data_dir);
    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();
    var engine = try Engine.init(allocator, .{ .data_dir = data_dir }, &pool);
    defer engine.deinit();
    try engine.appendPoints(1, &.{.{ .ts = 10, .value = 5 }});
    try engine.flush();
    try engine.unreadable_segments.put(allocator, engine.man.segments.items[0].id, {});
    for (0..2) |_| {
        try engine.appendPoints(1, &.{.{ .ts = 10, .value = 3 }});
        try engine.flush();
    }
    try engine.compactAll();
    engine.unreadable_segments.clearRetainingCapacity();
    try expectPoints(&engine, 1, &.{.{ .ts = 10, .value = 3 }});
    try engine.compactAll();
    try expectPoints(&engine, 1, &.{.{ .ts = 10, .value = 3 }});
}

test "Engine: a merged segment does not outrank a newer one of its level" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const data_dir = try tmp.dir.realPathFileAlloc(std.testing.io, ".", allocator);
    defer allocator.free(data_dir);
    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();
    var engine = try Engine.init(allocator, .{ .data_dir = data_dir }, &pool);
    defer engine.deinit();
    // Two L2 segments that share ts 1: the newer one written while the older
    // one is set aside.
    try engine.appendPoints(1, &.{ .{ .ts = 1, .value = 5 }, .{ .ts = 30, .value = 0 } });
    try engine.flush();
    try engine.compactAll();
    try compactL1Now(&engine);
    try engine.unreadable_segments.put(allocator, engine.man.segments.items[0].id, {});
    try engine.appendPoints(1, &.{.{ .ts = 1, .value = 3 }});
    try engine.flush();
    try engine.compactAll();
    try compactL1Now(&engine);
    engine.unreadable_segments.clearRetainingCapacity();
    const expected = [_]types.Point{ .{ .ts = 1, .value = 3 }, .{ .ts = 30, .value = 1 } };
    // A newer point inside the range of the older segment only.
    try engine.appendPoints(1, &.{.{ .ts = 30, .value = 1 }});
    try engine.flush();
    try expectPoints(&engine, 1, &expected);
    try engine.compactAll();
    try expectPoints(&engine, 1, &expected);
}

test "Engine: a compaction kept off a set-aside segment does not outrank a flush in flight" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const data_dir = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(data_dir);
    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 2 });
    defer pool.deinit();
    var engine = try Engine.init(allocator, .{ .data_dir = data_dir }, &pool);
    defer engine.deinit();
    for ([_]i64{ 5, 1, 2 }) |value| {
        try engine.appendPoints(1, &.{.{ .ts = 10, .value = value }});
        try engine.flush();
    }
    try engine.unreadable_segments.put(allocator, engine.man.segments.items[0].id, {});
    try engine.appendPoints(1, &.{.{ .ts = 10, .value = 3 }});

    // The flush takes its segment id and waits to publish.
    const next = engine.man.next_segment_id;
    engine.man.publish_mu.lockUncancelable(io);
    const Run = struct {
        fn flush(e: *Engine) void {
            e.flush() catch {};
        }
        fn compact(e: *Engine) void {
            e.compactAll() catch {};
        }
    };
    const flusher = try std.Thread.spawn(.{}, Run.flush, .{&engine});
    while (true) {
        engine.mu.lockUncancelable(io);
        const taken = engine.man.next_segment_id != next;
        engine.mu.unlock(io);
        if (taken) break;
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    const compactor = try std.Thread.spawn(.{}, Run.compact, .{&engine});
    try io.sleep(.fromMilliseconds(200), .awake);
    engine.man.publish_mu.unlock(io);
    flusher.join();
    compactor.join();
    try expectPoints(&engine, 1, &.{.{ .ts = 10, .value = 3 }});
}

test "Engine: only what overlaps a set-aside segment is kept from compaction" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const data_dir = try tmp.dir.realPathFileAlloc(std.testing.io, ".", allocator);
    defer allocator.free(data_dir);
    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();
    var engine = try Engine.init(allocator, .{ .data_dir = data_dir }, &pool);
    defer engine.deinit();
    try engine.appendPoints(1, &.{.{ .ts = 10, .value = 5 }});
    try engine.flush();
    const aside = engine.man.segments.items[0].id;
    try engine.unreadable_segments.put(allocator, aside, {});
    for ([_]types.Point{ .{ .ts = 10, .value = 3 }, .{ .ts = 100, .value = 1 }, .{ .ts = 200, .value = 2 } }) |point| {
        try engine.appendPoints(1, &.{point});
        try engine.flush();
    }
    try engine.compactAll();
    var level0: usize = 0;
    var above: usize = 0;
    for (engine.man.segments.items) |seg| {
        if (seg.level == 0) level0 += 1 else {
            above += 1;
            try std.testing.expectEqual(@as(i64, 100), seg.min_ts);
        }
    }
    // The set-aside segment and the one that overlaps it stay; the rest merge.
    try std.testing.expectEqual(@as(usize, 2), level0);
    try std.testing.expectEqual(@as(usize, 1), above);
    try expectPoints(&engine, 1, &.{ .{ .ts = 10, .value = 3 }, .{ .ts = 100, .value = 1 }, .{ .ts = 200, .value = 2 } });
}

test "Engine: a segment held back does not widen what a compaction folds in" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const data_dir = try tmp.dir.realPathFileAlloc(std.testing.io, ".", allocator);
    defer allocator.free(data_dir);
    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();
    var engine = try Engine.init(allocator, .{ .data_dir = data_dir }, &pool);
    defer engine.deinit();
    try engine.appendPoints(1, &.{ .{ .ts = 0, .value = 0 }, .{ .ts = 1000, .value = 0 } });
    try engine.flush();
    try engine.unreadable_segments.put(allocator, engine.man.segments.items[0].id, {});
    // One flush inside its range stays at level 0; the later ones merge.
    for ([_]i64{ 500, 2000, 3000 }) |ts| {
        try engine.appendPoints(1, &.{.{ .ts = ts, .value = 1 }});
        try engine.flush();
    }
    try engine.compactAll();
    const merged = for (engine.man.segments.items) |seg| {
        if (seg.level == 1) break seg.id;
    } else return error.NothingMerged;
    try engine.appendPoints(1, &.{.{ .ts = 4000, .value = 1 }});
    try engine.flush();
    try engine.compactAll();
    for (engine.man.segments.items) |seg| {
        if (seg.id == merged) break;
    } else return error.MergedSegmentRewritten;
}

test "Engine: retention keeps a segment while an older one it overlaps remains" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const data_dir = try tmp.dir.realPathFileAlloc(std.testing.io, ".", allocator);
    defer allocator.free(data_dir);
    var pool = try thread_pool.ThreadPool.init(allocator, .{ .max_threads = 1 });
    defer pool.deinit();
    var engine = try Engine.init(allocator, .{
        .data_dir = data_dir,
        .retention_max_age_ms = 50,
        .retention_now_override = 100,
    }, &pool);
    defer engine.deinit();
    try engine.appendPoints(1, &.{ .{ .ts = 5, .value = 111 }, .{ .ts = 90, .value = 1 } });
    try engine.flush();
    try engine.appendPoints(1, &.{.{ .ts = 5, .value = 222 }});
    try engine.flush();
    try std.testing.expectEqual(@as(u32, 0), try engine.pruneExpired());
    try expectPoints(&engine, 1, &.{ .{ .ts = 5, .value = 222 }, .{ .ts = 90, .value = 1 } });
    engine.config.retention_now_override = 1000;
    try std.testing.expectEqual(@as(u32, 2), try engine.pruneExpired());
    try expectPoints(&engine, 1, &.{});
}
