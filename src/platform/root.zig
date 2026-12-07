//! Interception, per operating system: steer applications' connections to
//! the relay, answer where each one was going, and learn host names from
//! the DNS answers applications receive.
//!
//! Every platform's `Interceptor` has the same surface:
//!   relay_bind: Relay.Bind                 where the relay must listen
//!   UdpRelay                               engine.UdpRelay(its own route)
//!   init(io, Options) !Interceptor         deinit(*Interceptor, io)
//!   origins(*Interceptor) Relay.Origins
//!   replies(*Interceptor) UdpRelay.Replies how UDP replies reach applications
//!   setLoopback(*Interceptor, bool) !void
//!   run(*Interceptor, io, *Engine, *UdpRelay) !void
//!       its ongoing work (learning host names; handing datagrams to the
//!       UDP relay; on Windows, also moving packets), until canceled

const builtin = @import("builtin");
const std = @import("std");
const engine = @import("engine");

pub const Options = struct {
    relay_port: u16,
    /// Whether the relay listens on ::1 as well as 127.0.0.1.
    relay_v6: bool,
    /// Intercept connections to loopback addresses too.
    loopback: bool = false,
    /// Which processes to intercept; null for all. Linux: a cgroup v2
    /// directory, whose processes and their descendants are intercepted.
    /// Windows: a process pattern, as in rules (a name, or a path).
    scope: ?[]const u8 = null,
};

pub const Interceptor = switch (builtin.os.tag) {
    .linux => @import("linux/Interceptor.zig"),
    .windows => @import("windows/Interceptor.zig"),
    .macos => @import("macos/Interceptor.zig"),
    else => Unsupported,
};

/// Keeps the program building on systems whose interceptor is not written
/// yet; starting one reports that.
const Unsupported = struct {
    pub const relay_bind: engine.Relay.Bind = .loopback;
    pub const UdpRelay = engine.UdpRelay(void);

    pub fn init(_: std.Io, _: Options) error{Unsupported}!Unsupported {
        return error.Unsupported;
    }
    pub fn deinit(_: *Unsupported, _: std.Io) void {}
    pub fn origins(_: *Unsupported) engine.Relay.Origins {
        unreachable;
    }
    pub fn replies(_: *Unsupported) UdpRelay.Replies {
        unreachable;
    }
    pub fn setLoopback(_: *Unsupported, _: bool) error{Unsupported}!void {
        return error.Unsupported;
    }
    pub fn run(_: *Unsupported, _: std.Io, _: *engine.Engine, _: *UdpRelay) std.Io.Cancelable!void {}
};

test {
    std.testing.refAllDecls(@This());
}
