//! Proxy protocols: tunnels through SOCKS5 and HTTP CONNECT proxies.

pub const tunnel = @import("tunnel.zig");
pub const socks5 = @import("socks5.zig");
pub const http = @import("http.zig");

pub const Target = tunnel.Target;
pub const open = tunnel.open;

test {
    @import("std").testing.refAllDecls(@This());
}
