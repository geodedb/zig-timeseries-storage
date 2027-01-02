// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros

//! fsync for directories, which makes new, renamed and deleted entries
//! durable. `std.Io.Dir` has no such call in 0.16.

const std = @import("std");
const builtin = @import("builtin");

/// fsync `dir`. The handle may be an O_PATH one (the default of
/// `openDir`), on which fsync fails, so this opens "." below it with
/// `.iterate = true`. Windows has no directory fsync; NTFS journals
/// directory changes.
pub fn syncDir(dir: std.Io.Dir) !void {
    if (builtin.os.tag == .windows) return;
    const io = std.Io.Threaded.global_single_threaded.io();
    var real_dir = try dir.openDir(io, ".", .{ .iterate = true });
    defer real_dir.close(io);
    const file = std.Io.File{ .handle = real_dir.handle, .flags = .{ .nonblocking = false } };
    try file.sync(io);
}

/// `syncDir` for a path; "" is the current directory.
pub fn syncDirPath(path: []const u8) !void {
    const io = std.Io.Threaded.global_single_threaded.io();
    var dir = try std.Io.Dir.cwd().openDir(io, if (path.len == 0) "." else path, .{});
    defer dir.close(io);
    try syncDir(dir);
}
