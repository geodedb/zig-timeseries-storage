# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- New segments use the magics TSSEG004 (plaintext) and TSSEG005 (encrypted) with a block encoding that represents every 64-bit timestamp. TSSEG002 and TSSEG003 segments stay readable; earlier versions refuse the new files. Blocks whose timestamps contradict their header return `LegacyTimestampMismatch` or `BlockCorrupted` (SONNY-8466).
- Timestamps in TSSEG001 to TSSEG003 blocks are restored where only one solution exists. Compaction leaves out a segment it cannot decode and merges the others. `EngineConfig.legacy_timestamps = .as_decoded` returns unrepairable points as decoded, counted in `StatsSnapshot.legacy_blocks_as_decoded` (SONNY-8466).
- `flush` returns `FlushFailed` when a segment could not be written, and `appendPoints` returns it when no memtable has room left. The points stay readable and the flush can be retried (SONNY-8466).
- `Engine.init` starts an empty store only when both manifest slots and all segment files are missing, and returns `ManifestMissing` for segment files without a manifest. A slot that cannot be read fails the open. When one slot is damaged the other is used, `StatsSnapshot.manifest_fallbacks` is 1 and `lastBackgroundError` returns the cause (SONNY-8466).
- Queries return one point per timestamp, the one written last, whatever its value and whether it is in memory or in a segment. Compaction and WAL replay keep to the same rule. Where an earlier version wrote several points of one timestamp in one flush, the highest value counts (SONNY-8466).
- Segment readers in use by a query keep their address while the reader cache changes (SONNY-8466).
- The footer migration checks the blocks of a segment and writes a footer only where nothing but a partial footer follows them. It returns `SegmentCorrupted` for other files and leaves them unchanged. `migrateSegment` replaces its destination at the end, also when that is the source (SONNY-8466).
- Segments with a partial or damaged footer are read without it. Compaction leaves out a damaged segment and merges the others (SONNY-8466).
- A new store gets a random identity in `ts.uuid` and its manifests. Existing stores keep theirs. An earlier version opens a new store once it has a manifest, that is after its first flush or sync (SONNY-8466).
- `wal_recovery = .salvage` drops a segment only when it is missing or damaged; any other error fails the open. `.fail_closed` returns `InvalidFormat` for a WAL record with a malformed payload (SONNY-8466).
- `backup.snapshot` copies one consistent state of an engine in use, with every point appended before the call, and syncs the files and the directory. `Engine.holdFiles` and `releaseFiles` give the same to callers that copy the files themselves (SONNY-8466).
- `backup.restore` returns `InvalidBackupSource` for a directory without a manifest or with a damaged manifest slot. `backup.restoreWithKey` restores an encrypted store (SONNY-8466).
- Compaction leaves segments that overlap an unreadable one where they are (SONNY-8466).
- New segments never take the id of an existing file (SONNY-8466).

### Fixed

- Queries verify a block before they skip it because of its header, and return an error for a damaged one (SONNY-8466).
- `pruneExpired` waits for a running compaction. In strict mode concurrent appends to one series are checked in the order in which they are written. A manifest above the size limit of the reader is not written (SONNY-8466).
- New segments, manifests and WAL files, and a shortened WAL, are followed by an fsync of their directory (SONNY-8466).
- `deinit`, `flush` and `compactAll` return when the thread pool was shut down with `cancel_pending` before a queued flush or compaction ran. Such a flush returns `FlushFailed`, `lastBackgroundError` returns `TaskCancelled`, and the points stay in the WAL (SONNY-8466).
- The WAL checkpoint of a flush covers exactly the points in its segment, also across restarts (SONNY-8466).
- Compaction and segment readers release everything they hold when an allocation fails (SONNY-8466).
- A flush splits a series that has more points than one block holds (SONNY-8466).
- Readers that start at an indexed block use its offset and its block index. A segment with interleaved series is written without a footer (SONNY-8466).
- Queries return the points of every series in an encrypted segment, also from files of earlier versions. Points that an application did not get before can appear after the update (SONNY-8466).
- A segment file cut between two blocks, or one where the series id in the header of an encrypted block changed, was read and compacted as if it were whole. Each segment is now checked against its footer and the manifest's point count when it is opened and before it is compacted; a difference is an error and the file is kept (SONNY-8466).
- `error.BlockTooLarge`, `error.EndOfStream`, `error.UnexpectedEOF`, `error.DecryptionFailed` and `error.UnexpectedPlaintextSegment` count as segment integrity failures (SONNY-8466).
- A segment the system cannot read (permissions, an I/O error) made every compaction fail. After three failures it is now left out and tried again every 16 flushes. `Engine.segmentsSetAside` lists it and damaged segments, and `StatsSnapshot.segments_set_aside` counts them (SONNY-8466).
- Retention removed a segment although an older one it overlaps stayed, which could bring back values it had replaced. It is now kept until the older one expires too (SONNY-8466).
## [0.2.28] - 2026-12-30

### Changed

- Use WAL v0.1.31 for bounded reads during checkpoint compaction.
  This keeps the Geode storage modules on one revision (SONNY-738).
  [Review the release changes](https://gitlab.devnw.com/zig/timeseries-storage/-/merge_requests/4).

## [0.2.27] - 2026-12-21

### Changed

- Align wal v0.1.29, uuid v0.1.12, thread-pool v0.2.12 for Geode (SONNY-6477).

### Added

- Initial project structure
- Core library implementation
- Unit and integration tests
- CI/CD pipeline
- Documentation

## [0.2.26] - 2026-12-14

### Changed

- Converge WAL on v0.1.28 and UUID on v0.1.11 for SONNY-6477.

## [0.2.25] - 2026-11-17

### Changed

- wal v0.1.26 -> v0.1.27 (otel v0.1.30, grpc-zig v0.1.16), so this library and its consumers (geode) resolve a single wal, otel and thread-pool (SONNY-6630).

## [0.2.24] - 2026-11-16

### Changed

- wal v0.1.25 -> v0.1.26 and uuid (untagged `c8206cb`) -> v0.1.10, which
  carry otel v0.1.29 and json v0.1.21, so timeseries-storage and its
  consumers resolve a single thread-pool (SONNY-6630).

## [0.2.23] - 2026-11-15

### Fixed

- The batch-mode WAL syncer no longer fdatasyncs an unchanged `ts.wal`
  every `wal_sync_interval_ms` (about ten times a second at the default
  100 ms) (SONNY-6634). `WalManager.sync()` now skips the fdatasync when
  nothing was appended since the last successful one; the first sync
  after open still runs, and a failed sync is retried on the next tick.

### Added

- `WalManager.syncCount()`: the number of fdatasyncs issued against
  `ts.wal`.

## [0.2.22] - 2026-11-15

### Fixed

- `Engine` no longer leaks a descriptor on its data directory
  (SONNY-6623). `Engine.init` opened `data_dir` for the WAL and the wal
  library only borrows it; `Engine.deinit` now closes it after the WAL is
  torn down, and `Engine.init` closes it if it fails after the open.
  Embedders that closed `eng.wal.inner.dir` themselves must stop doing so.
- A WAL compaction that the wal library refuses after a flush
  (`WalEncryptionMismatch` / `WalAuthFailed` / `WalCorrupted`) is no longer
  reported as a flush background error or through `error_callback`
  (SONNY-6622). The flush is durable and the WAL file is unchanged and
  stays usable. The refusal is logged and counted.

### Added

- `StatsSnapshot.wal_compactions_refused` (default `0`): post-flush WAL
  compactions the wal library refused.

### Changed

- wal v0.1.24 (SONNY-6620). Its recovery and compaction fail closed with
  `WalEncryptionMismatch`, `WalAuthFailed` and `WalCorrupted` and leave the
  file untouched, and it adds opt-in `salvage_corrupt_records`. The
  pre-open check added in 0.2.21 (`src/wal_precheck.zig`) is removed in
  favour of the library's; behaviour, error names and
  `WalConfig.salvage_corrupt_records` are unchanged. `WalError` now unions
  `wal.RecoveryError`.
- thread_pool v0.2.11, the revision wal v0.1.24 and geode pin.

## [0.2.21] - 2026-11-15

### Fixed

- `Engine.init` no longer truncates `ts.wal` when it cannot read it
  (SONNY-6615). A plaintext WAL opened with an encryption key, an encrypted
  WAL opened without one, or an encrypted WAL opened with the wrong key
  used to be truncated to zero bytes, losing every point not yet flushed.
  The WAL is now checked read-only before the wal library opens it, and a
  failed open leaves the file byte-for-byte intact.
- A corrupt record in the middle of the WAL no longer silently drops the
  valid records after it. The default `wal_recovery = .fail_closed` refuses
  to open; `.salvage` cuts the log at the bad record, but only when a valid
  record precedes it.
- A genuine torn tail is still truncated, from the first bad record onward
  only.

### Added

- New `WalError` (and so `EngineError`) members:
  - `WalEncryptionMismatch`: the WAL was written in the other key mode.
  - `WalAuthFailed`: no WAL record authenticates under the configured key.
  - `WalCorrupted`: a corrupt record has valid records after it.
- `WalConfig.salvage_corrupt_records` (default `false`); the engine sets it
  from `wal_recovery = .salvage`.

### Changed

- Includes v0.2.19 (thread_pool v0.2.10) and v0.2.20 (wal v0.1.23), which
  were tagged from a release branch and had not been merged to `main`.

## [0.2.20] - 2026-11-12

### Changed

- Converge wal v0.1.23, which keeps the LSN anchor when compaction empties
  the log (SONNY-6424). Geode, graph-storage and raft pin the same wal
  revision.

## [0.2.19] - 2026-11-12

### Changed

- Converge thread_pool v0.2.10, which fixes data races in the pool's
  work-stealing queues (SONNY-6375). Geode shares `*ThreadPool` with this
  library, so both must pin the same thread_pool revision.

## [0.2.13] - 2026-09-15

### Changed

- Converge grpc_zig v0.1.10 (GAP-0838 diamond sync).

## [0.2.12] - 2026-09-12

### Changed

- Converge thread_pool v0.2.7, fips v0.1.1, protobuf v0.1.5, config v0.1.13 (GAP-0838 diamond sync).

## [0.2.11] - 2026-09-12

### Changed

- Converge thread_pool v0.2.7, fips v0.1.1, protobuf v0.1.5 (GAP-0838 diamond sync).

## [0.1.0] - YYYY-MM-DD

### Added

- Initial release
- Basic functionality
- Documentation and examples

[Unreleased]: https://gitlab.devnw.com/zig/timeseries-storage/-/compare/v0.2.28...HEAD
[0.2.28]: https://gitlab.devnw.com/zig/timeseries-storage/-/compare/v0.2.27...v0.2.28
[0.1.0]: https://gitlab.com/devnw/zig/timeseries_storage/-/releases/v0.1.0
