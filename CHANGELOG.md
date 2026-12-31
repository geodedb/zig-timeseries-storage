# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- Compaction no longer drops data when a block cannot be decoded. It now fails,
  returns the error to the caller, keeps every input segment and the manifest as
  they were, and removes its partial output. The damaged segment is logged and
  left out of later compactions until the engine is opened again, so the other
  segments go on compacting and ingest is not affected.
  Every failure to read an input counts as damage, except a shortage of memory,
  space or descriptors, an I/O or permission error, a busy device and
  cancellation.
- `error.DecryptionFailed`, `error.CorruptData`, `error.EndOfStream` and
  `error.BlockTooLarge` and `error.UnexpectedEOF` count as segment integrity
  failures. A block that ends
  before its last point is damage like any other.
- In an encrypted segment holding several series, only the first one in the
  file could be read through the footer index; the others answered
  `error.DecryptionFailed`. No data was lost: such files, including those
  written by 0.2.27, read correctly without being rewritten.
- After a reopen with unflushed records, appends were numbered from the last
  checkpoint instead of the end of the WAL. A flush in that session left later
  records numbered below the checkpoint, and the next open skipped them.
  Records are now replayed by their position in the WAL, and numbering goes on
  above both the WAL and the manifest. In a store already in this state, the
  first open recovers the skipped records that are still in the WAL, those
  appended since its last flush. Points a later flush had passed are gone.
- A segment that could not be read (permissions, an I/O error) made every
  compaction fail for good. After three failures in a row it is now set aside,
  tried again every 16 flushes, and listed by `segmentsSetAside` and counted
  in `segments_set_aside`, as damaged segments are.
- A segment file cut between two blocks, or one where a bit changed in the
  series id of an encrypted block, was read and compacted as if it were whole:
  points disappeared or moved to another series. Each segment is now checked
  against its footer and the manifest's point count when it is opened and
  before it is compacted; a difference fails the query or the compaction with
  `error.CorruptData` and the file is kept.
- Of two writes of one timestamp in a series, reads returned both until a
  compaction, which then kept the larger value. The newest write now wins in
  queries, flushes and compaction, also after a restart. `MergeIterator` returns
  one point per timestamp, from the last-added iterator, counts the others in
  `superseded`, and compaction no
  longer lets an older segment's copy pass a newer one by taking a new id.
  Data already stored: between segments the order is known from level and id,
  except where an earlier compaction has merged them out of that order. Within
  one block written before this version, copies of a timestamp are stored by
  value, so which was written last cannot be known; the larger is returned, as
  compaction kept it. A block whose timestamps cannot be trusted keeps every
  point, neither hiding one of another source nor hidden by it; compaction
  leaves it as it is. `SegmentIterator`, which reads a segment file as stored,
  returns every copy a block holds.
- A merged segment could outrank a flush that had not published yet, and keep an
  old value for good. A segment newer than one set aside, and sharing part of
  its time range, no longer holds the rest back: the rest is compacted as
  usual. When nothing else is left, such segments are merged once at level 0,
  after a running flush, and not rewritten again.
- Retention removed a segment although an older segment that overlaps it
  stayed, which brought back the values it had replaced. It is now kept until
  the older one expires too.
- `backup.snapshot` copied the files while appends, flushes, compaction and
  retention went on, so a copy could miss points or fail to open. Compaction
  and retention now wait for the copy; appends and queries wait only while the
  WAL, the manifest and the newest segments are copied.
- A flush that failed (no space, an fsync error, no memory) discarded its
  memtable, and the next flush took the checkpoint past it: the points were
  gone. `flush` also reported success. The memtable now stays readable and is
  retried, `flush` returns the error, and while the retry fails `appendPoints`
  refuses further points once the memtable is full.
- A point appended while a flush was running could be lost. The flush took
  its WAL checkpoint after writing the segment, so it covered records whose
  points were only in the new memtable: a crash or a clean close (which does
  not flush that memtable) dropped them. The checkpoint is now taken when the
  memtable is swapped out.
- A block of an encrypted segment that failed to decode after decryption
  released its buffer twice, which could stop the process.
- A delta-of-delta of exactly 64, 256 or 2048 was read back negative, moving
  that timestamp and every later one in the block. Blocks still as a flush wrote
  them now read correctly. **Blocks that 0.2.27 has compacted since keep the
  wrong timestamps for good**: compaction wrote the misread values back.
- A delta-of-delta outside 32 bits (with millisecond timestamps, a change of
  step of more than about 24.8 days) was stored truncated. A series now starts
  a new block at such a point. **Blocks already written this way are not
  repaired, apart from the case below: they read with wrong timestamps from
  that point to the end of the block, and no error says so.** The only source
  for the right values is a copy from before.
- One such case is repaired when read, and written correctly by compaction: a
  block with exactly one step backwards, no step forwards of 2^32 or more, and
  a header maximum 2^32 past its last timestamp, which is what a single gap of 2^31 to 2^32 - 1 (with
  milliseconds, 24.8 to 49.7 days) leaves. Other blocks whose timestamps are
  out of order or disagree with their header are read as before, logged once
  as "timestamps cannot be trusted" with series and segment, and counted in
  `untrusted_blocks`. They are found when a query or a compaction reads them.
- Timestamps near the limits of `i64` overflowed in the encoder.
- A flush of more than 65,536 points of one series failed, which the default
  memtable size allows. The series is now written as several blocks.

### Known limitations

- The authentication tag of an encrypted block does not cover its header. The
  segment checks above do not notice blocks other than a series' first
  exchanging series ids, altered timestamp bounds in a header (a range query
  can then leave the block out), or a cut segment whose point count the
  manifest does not know. Follow-up: bind the header into the tag in a new
  segment format.
- While a segment is set aside, segments that share part of its time range and
  are newer are merged only once, at level 0. When every flush does, level 0
  grows by one segment per two full flushes for as long as it stays set aside,
  and smaller flushes are rewritten until a merged segment is larger than a
  memtable.

### Changed

- Compaction treats a block whose decoded timestamps or count differ from its
  header as damaged and keeps the segment, so that a truncated block is not
  rewritten: its header is what still records the true range.
- The decoder answers `error.CorruptData` for a code no encoder writes. Steps
  past the `i64` limits still wrap, as 0.2.27 stored them.

### Upgrading

- The on-disk format is unchanged: 0.2.27 opens a store written by this version.
  It reads only the first series of an encrypted segment, whichever version
  wrote it, so an encrypted store does not read back whole under 0.2.27.
  Going back to 0.2.27 brings the faults above back, and its compaction
  rewrites what it misreads. Copy the data directory before the first start.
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
