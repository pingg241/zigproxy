//! zigproxy's desktop app: a window for choosing programs, writing rules
//! and starting or stopping zigproxy, with no terminal and no JSON to edit.
//! It runs as the user; zigproxy, which needs administrator rights, runs as
//! its own process and is driven through its control interface.

const std = @import("std");
const builtin = @import("builtin");

pub fn main(init: std.process.Init) !u8 {
    switch (builtin.os.tag) {
        .windows => return @import("win32.zig").run(init.gpa, init.io),
        .linux => return @import("x11.zig").run(init.gpa, init.io),
        else => {
            std.debug.print("zigproxy-app: the desktop app runs on Windows and Linux\n", .{});
            return 1;
        },
    }
}
