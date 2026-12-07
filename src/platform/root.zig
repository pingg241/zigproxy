//! Interception, per operating system: steer applications' connections to
//! the relay and answer where each one was going.

const builtin = @import("builtin");

pub const Interceptor = switch (builtin.os.tag) {
    .linux => @import("linux/Interceptor.zig"),
    else => @compileError("no interceptor for " ++ @tagName(builtin.os.tag) ++ " yet"),
};

test {
    @import("std").testing.refAllDecls(@This());
}
