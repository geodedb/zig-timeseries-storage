// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros

//! A disk that loses power, for `tests/crash_model.zig`. Linux only.
//!
//! Built as an object of its own and linked into the test, where its
//! `write`, `fsync`, `renameat` and so on take the place of those in libc.
//! Below the root given to `disk_start` it counts the operations that change
//! something. The chosen one fails, half done if it is a write, and so does
//! every later one. `disk_power_loss` then takes back a random part of what
//! no fsync has made durable:
//!
//!   - the end of a file that was written after the file's last fsync,
//!   - the newest creations, renames and removals in a directory since the
//!     last fsync of the directory. (An fsync of the file does not cover its
//!     name, which is stricter than some file systems are.)
//!
//! Overwritten and truncated bytes are not brought back.

const std = @import("std");
const linux = std.os.linux;

const allocator = std.heap.page_allocator;

const Change = struct {
    kind: enum { create, rename, remove },
    /// The name that was created, removed or renamed to.
    path: []u8,
    /// What it was called before a rename.
    from: ?[]u8 = null,
    /// The file that a rename replaced or a removal took away.
    old: ?[]u8 = null,

    fn dir(self: Change) []const u8 {
        return std.fs.path.dirname(self.path).?;
    }
};

var lock: std.atomic.Mutex = .unlocked;
var root: []const u8 = "";
var running = false;
/// Changes still to come before the power is cut.
var left: u64 = 0;
var dead = false;
var prng: std.Random.DefaultPrng = .init(0);
/// The length that each file has for certain.
var synced: std.StringHashMapUnmanaged(u64) = .empty;
var changes: std.ArrayList(Change) = .empty;

extern "c" fn __errno_location() *c_int;

fn acquire() void {
    while (!lock.tryLock()) std.atomic.spinLoopHint();
}

/// Turn the result of a system call into that of a libc function.
fn result(rc: usize) isize {
    const signed: isize = @bitCast(rc);
    if (signed >= 0 or signed < -4095) return signed;
    __errno_location().* = @intCast(-signed);
    return -1;
}

fn ioError() isize {
    return result(@bitCast(-@as(isize, @intFromEnum(linux.E.IO))));
}

/// The path of `fd` if it is on this disk.
fn pathOf(fd: c_int, buf: []u8) ?[]const u8 {
    var name: [32]u8 = undefined;
    const link = std.fmt.bufPrintZ(&name, "/proc/self/fd/{d}", .{fd}) catch unreachable;
    const n: isize = @bitCast(linux.readlink(link, buf.ptr, buf.len));
    if (n <= 0) return null;
    return tracked(buf[0..@intCast(n)]);
}

fn tracked(path: []const u8) ?[]const u8 {
    if (!running or !std.mem.startsWith(u8, path, root)) return null;
    if (std.mem.endsWith(u8, path, " (deleted)")) return null;
    return path;
}

fn resolve(dir: c_int, name: [*:0]const u8, buf: *[4096]u8) ?[]const u8 {
    if (!running) return null;
    const rel = std.mem.span(name);
    if (rel.len > 0 and rel[0] == '/') return tracked(rel);
    var dir_buf: [2048]u8 = undefined;
    const base = pathOf(dir, &dir_buf) orelse return null;
    return std.fmt.bufPrint(buf, "{s}/{s}", .{ base, rel }) catch null;
}

/// Count a change. False if the power is off; `last` is set for the one
/// during which it goes off.
fn allowed(last: *bool) bool {
    last.* = false;
    if (dead) return false;
    if (left > 0) {
        left -= 1;
        return true;
    }
    dead = true;
    last.* = true;
    return false;
}

fn dupe(bytes: []const u8) []u8 {
    return allocator.dupe(u8, bytes) catch @panic("OOM");
}

fn openRaw(path: []const u8, flags: linux.O) ?i32 {
    const z = allocator.dupeZ(u8, path) catch @panic("OOM");
    defer allocator.free(z);
    const rc = result(linux.openat(linux.AT.FDCWD, z, flags, 0o600));
    return if (rc < 0) null else @intCast(rc);
}

/// The content of a file, null for a directory or no file.
fn readAll(path: []const u8) ?[]u8 {
    const fd = openRaw(path, .{}) orelse return null;
    defer _ = linux.close(fd);
    var list: std.ArrayList(u8) = .empty;
    while (true) {
        list.ensureUnusedCapacity(allocator, 1 << 16) catch @panic("OOM");
        const room = list.unusedCapacitySlice();
        const n = result(linux.read(fd, room.ptr, room.len));
        if (n < 0) return null; // a directory
        if (n == 0) break;
        list.items.len += @intCast(n);
    }
    return list.toOwnedSlice(allocator) catch @panic("OOM");
}

fn writeAll(path: []const u8, bytes: []const u8) void {
    const fd = openRaw(path, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }) orelse @panic("disk: open");
    defer _ = linux.close(fd);
    var rest = bytes;
    while (rest.len > 0) {
        const n = result(linux.write(fd, rest.ptr, rest.len));
        if (n <= 0) @panic("disk: write");
        rest = rest[@intCast(n)..];
    }
}

fn exists(path: []const u8) bool {
    const fd = openRaw(path, .{ .PATH = true }) orelse return false;
    _ = linux.close(fd);
    return true;
}

fn setSynced(path: []const u8, len: u64) void {
    const gop = synced.getOrPut(allocator, path) catch @panic("OOM");
    if (!gop.found_existing) gop.key_ptr.* = dupe(path);
    gop.value_ptr.* = len;
}

fn record(change: Change) void {
    changes.append(allocator, change) catch @panic("OOM");
}

// ----------------------------------------------------------------------
// For the test.
// ----------------------------------------------------------------------

/// Watch the files below `path`, which are durable as they are, and cut the
/// power at the change after the next `count`.
export fn disk_start(path: [*:0]const u8, count: u64, seed: u64) void {
    acquire();
    defer lock.unlock();
    root = dupe(std.mem.span(path));
    left = count;
    dead = false;
    prng = .init(seed);
    synced.clearRetainingCapacity();
    changes.clearRetainingCapacity();
    running = true;
}

export fn disk_is_dead() bool {
    acquire();
    defer lock.unlock();
    return dead;
}

/// Stop watching. If the power went off, leave what the disk holds.
export fn disk_power_loss() void {
    acquire();
    defer lock.unlock();
    running = false;
    if (!dead) return;
    const random = prng.random();

    var it = synced.iterator();
    while (it.next()) |entry| {
        const content = readAll(entry.key_ptr.*) orelse continue;
        if (content.len <= entry.value_ptr.*) continue;
        const keep = random.intRangeAtMost(u64, entry.value_ptr.*, content.len);
        writeAll(entry.key_ptr.*, content[0..@intCast(keep)]);
    }

    var undo = random.uintAtMost(usize, changes.items.len);
    while (undo > 0) : (undo -= 1) {
        const change = changes.pop().?;
        const path = allocator.dupeZ(u8, change.path) catch @panic("OOM");
        if (change.from) |from| {
            const old_name = allocator.dupeZ(u8, from) catch @panic("OOM");
            _ = linux.renameat(linux.AT.FDCWD, path, linux.AT.FDCWD, old_name);
        } else if (change.kind == .create) {
            _ = linux.unlinkat(linux.AT.FDCWD, path, 0);
        }
        if (change.old) |old| writeAll(change.path, old);
    }
}

// ----------------------------------------------------------------------
// In place of libc.
// ----------------------------------------------------------------------

export fn openat(dir: c_int, name: [*:0]const u8, flags: linux.O, mode: c_uint) c_int {
    acquire();
    defer lock.unlock();
    var buf: [4096]u8 = undefined;
    const path = resolve(dir, name, &buf);
    const creates = path != null and flags.CREAT and !exists(path.?);
    if (path != null and (creates or flags.TRUNC)) {
        var last: bool = undefined;
        if (!allowed(&last)) return @intCast(ioError());
    }
    const rc = result(linux.openat(dir, name, flags, mode));
    if (rc >= 0 and path != null) {
        if (creates) record(.{ .kind = .create, .path = dupe(path.?) });
        if (creates or flags.TRUNC) setSynced(path.?, 0);
    }
    return @intCast(rc);
}

export fn openat64(dir: c_int, name: [*:0]const u8, flags: linux.O, mode: c_uint) c_int {
    return openat(dir, name, flags, mode);
}

/// Write `total` bytes with `run`, or half of them when the power goes off.
fn writing(fd: c_int, first: []const u8, offset: ?i64, context: anytype) isize {
    acquire();
    defer lock.unlock();
    var buf: [4096]u8 = undefined;
    if (pathOf(fd, &buf)) |path| {
        var last: bool = undefined;
        // Files opened before `disk_start` had all of their bytes synced.
        if (!synced.contains(path)) {
            const content = readAll(path) orelse &.{};
            setSynced(path, content.len);
            allocator.free(content);
        }
        if (!allowed(&last)) {
            const half = first[0 .. first.len / 2];
            if (last and half.len > 0) {
                _ = if (offset) |o| linux.pwrite(fd, half.ptr, half.len, o) else linux.write(fd, half.ptr, half.len);
            }
            return ioError();
        }
    }
    return result(context.run(fd, offset));
}

const Bytes = struct {
    ptr: [*]const u8,
    len: usize,

    fn run(self: Bytes, fd: c_int, offset: ?i64) usize {
        return if (offset) |o| linux.pwrite(fd, self.ptr, self.len, o) else linux.write(fd, self.ptr, self.len);
    }
};

const Vectors = struct {
    ptr: [*]const std.posix.iovec_const,
    len: usize,

    fn run(self: Vectors, fd: c_int, offset: ?i64) usize {
        return if (offset) |o| linux.pwritev(fd, self.ptr, self.len, o) else linux.writev(fd, self.ptr, self.len);
    }

    fn first(self: Vectors) []const u8 {
        for (self.ptr[0..self.len]) |v| if (v.len > 0) return v.base[0..v.len];
        return "";
    }
};

export fn write(fd: c_int, ptr: [*]const u8, len: usize) isize {
    return writing(fd, ptr[0..len], null, Bytes{ .ptr = ptr, .len = len });
}

export fn pwrite(fd: c_int, ptr: [*]const u8, len: usize, offset: i64) isize {
    return writing(fd, ptr[0..len], offset, Bytes{ .ptr = ptr, .len = len });
}

export fn pwrite64(fd: c_int, ptr: [*]const u8, len: usize, offset: i64) isize {
    return pwrite(fd, ptr, len, offset);
}

export fn writev(fd: c_int, ptr: [*]const std.posix.iovec_const, len: c_uint) isize {
    const v: Vectors = .{ .ptr = ptr, .len = len };
    return writing(fd, v.first(), null, v);
}

export fn pwritev(fd: c_int, ptr: [*]const std.posix.iovec_const, len: c_uint, offset: i64) isize {
    const v: Vectors = .{ .ptr = ptr, .len = len };
    return writing(fd, v.first(), offset, v);
}

export fn pwritev64(fd: c_int, ptr: [*]const std.posix.iovec_const, len: c_uint, offset: i64) isize {
    return pwritev(fd, ptr, len, offset);
}

export fn ftruncate(fd: c_int, len: i64) c_int {
    acquire();
    defer lock.unlock();
    var buf: [4096]u8 = undefined;
    if (pathOf(fd, &buf)) |path| {
        var last: bool = undefined;
        if (!allowed(&last)) return @intCast(ioError());
        if (synced.getPtr(path)) |n| n.* = @min(n.*, @as(u64, @intCast(len)));
    }
    return @intCast(result(linux.ftruncate(fd, len)));
}

export fn ftruncate64(fd: c_int, len: i64) c_int {
    return ftruncate(fd, len);
}

export fn fsync(fd: c_int) c_int {
    acquire();
    defer lock.unlock();
    var buf: [4096]u8 = undefined;
    const path = pathOf(fd, &buf) orelse return @intCast(result(linux.fsync(fd)));
    var last: bool = undefined;
    if (!allowed(&last)) return @intCast(ioError());
    if (readAll(path)) |content| {
        setSynced(path, content.len);
        allocator.free(content);
        return 0;
    }
    // A directory: its changes stay, in the order they were made.
    var kept: usize = 0;
    for (changes.items) |change| {
        if (std.mem.eql(u8, change.dir(), path)) continue;
        changes.items[kept] = change;
        kept += 1;
    }
    changes.shrinkRetainingCapacity(kept);
    return 0;
}

export fn fdatasync(fd: c_int) c_int {
    return fsync(fd);
}

export fn renameat(old_dir: c_int, old_name: [*:0]const u8, new_dir: c_int, new_name: [*:0]const u8) c_int {
    acquire();
    defer lock.unlock();
    var old_buf: [4096]u8 = undefined;
    var new_buf: [4096]u8 = undefined;
    const old_path = resolve(old_dir, old_name, &old_buf);
    const new_path = resolve(new_dir, new_name, &new_buf);
    if (old_path == null or new_path == null) {
        return @intCast(result(linux.renameat(old_dir, old_name, new_dir, new_name)));
    }
    var last: bool = undefined;
    if (!allowed(&last)) return @intCast(ioError());
    const replaced = readAll(new_path.?);
    const rc = result(linux.renameat(old_dir, old_name, new_dir, new_name));
    if (rc < 0) return @intCast(rc);
    if (synced.fetchRemove(old_path.?)) |entry| {
        setSynced(new_path.?, entry.value);
    } else {
        _ = synced.remove(new_path.?);
    }
    record(.{ .kind = .rename, .path = dupe(new_path.?), .from = dupe(old_path.?), .old = replaced });
    return 0;
}

export fn unlinkat(dir: c_int, name: [*:0]const u8, flags: c_uint) c_int {
    acquire();
    defer lock.unlock();
    var buf: [4096]u8 = undefined;
    const path = resolve(dir, name, &buf) orelse return @intCast(result(linux.unlinkat(dir, name, flags)));
    if (!exists(path)) return @intCast(result(linux.unlinkat(dir, name, flags)));
    var last: bool = undefined;
    if (!allowed(&last)) return @intCast(ioError());
    const old = readAll(path);
    const rc = result(linux.unlinkat(dir, name, flags));
    if (rc < 0) return @intCast(rc);
    _ = synced.remove(path);
    record(.{ .kind = .remove, .path = dupe(path), .old = old });
    return 0;
}
