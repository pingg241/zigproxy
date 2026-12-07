//! Opening a tunnel to a destination through a chain of proxies, over any
//! byte stream. The handshakes only see an `Io.Reader` and an `Io.Writer`, so
//! they are tested against canned bytes and run unchanged over sockets.

const std = @import("std");
const Io = std.Io;
const core = @import("core");
const pattern = core.pattern;
pub const socks5 = @import("socks5.zig");
pub const http = @import("http.zig");

pub const Endpoint = core.Config.Endpoint;
pub const Ip = pattern.Ip;

/// Where a tunnel goes: an address, or a name the proxy resolves.
pub const Target = union(enum) {
    ip: struct { ip: Ip, port: u16 },
    name: struct { host: []const u8, port: u16 },

    pub fn port(t: Target) u16 {
        return switch (t) {
            inline else => |v| v.port,
        };
    }

    /// The target to reach a proxy endpoint: its address if it is a literal.
    pub fn ofEndpoint(e: Endpoint) Target {
        if (pattern.parseIp(e.host)) |ip| return .{ .ip = .{ .ip = ip, .port = e.port } };
        return .{ .name = .{ .host = e.host, .port = e.port } };
    }

    /// `host:port`, with IPv6 in brackets, as HTTP CONNECT and logs want it.
    pub fn format(t: Target, w: *Io.Writer) Io.Writer.Error!void {
        switch (t) {
            .name => |n| try w.print("{s}:{d}", .{ n.host, n.port }),
            .ip => |a| if (pattern.isV4(a.ip))
                try w.print("{f}:{d}", .{ pattern.fmtIp(a.ip), a.port })
            else
                try w.print("[{f}]:{d}", .{ pattern.fmtIp(a.ip), a.port }),
        }
    }
};

pub const HandshakeError = error{
    /// The proxy answered something that is not its protocol.
    ProtocolViolation,
    /// The proxy wants credentials, or refused the ones given.
    AuthRejected,
    /// The proxy is not allowed to, or will not, connect there.
    NotAllowed,
    /// The proxy could not reach the destination.
    TargetUnreachable,
    /// The destination refused the connection.
    TargetRefused,
    /// The proxy reported an internal failure or lacks support for the request.
    ProxyFailure,
};

pub const Error = HandshakeError || Io.Reader.Error || Io.Writer.Error;

/// Asks each hop in turn to connect to the next one, and the last to `target`.
/// On return the stream carries the destination's bytes.
pub fn open(r: *Io.Reader, w: *Io.Writer, hops: []const Endpoint, target: Target) Error!void {
    for (hops, 0..) |hop, i| {
        const next: Target = if (i + 1 < hops.len) .ofEndpoint(hops[i + 1]) else target;
        switch (hop.kind) {
            .socks5 => _ = try socks5.connect(r, w, next, hop.auth),
            .http => try http.connect(r, w, next, hop.auth),
        }
    }
}

test {
    _ = socks5;
    _ = http;
}

const testing = std.testing;

test "target formatting" {
    var buf: [64]u8 = undefined;
    const v6: Target = .{ .ip = .{ .ip = pattern.parseIp("2001:db8::1").?, .port = 443 } };
    try testing.expectEqualStrings("[2001:db8::1]:443", try std.fmt.bufPrint(&buf, "{f}", .{v6}));
    const name: Target = .ofEndpoint(.{ .kind = .http, .host = "proxy.lan", .port = 3128 });
    try testing.expectEqualStrings("proxy.lan:3128", try std.fmt.bufPrint(&buf, "{f}", .{name}));
    try testing.expect(Target.ofEndpoint(.{ .kind = .http, .host = "10.0.0.1", .port = 1 }) == .ip);
}

test "a chain asks each hop for the next" {
    const hops = [_]Endpoint{
        .{ .kind = .http, .host = "10.0.0.1", .port = 3128 },
        .{ .kind = .socks5, .host = "socks.lan", .port = 1080 },
    };
    const replies = "HTTP/1.1 200 Connection established\r\n\r\n" ++
        [_]u8{ 5, 0 } ++ [_]u8{ 5, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
    var r: Io.Reader = .fixed(replies);
    var out: [256]u8 = undefined;
    var w: Io.Writer = .fixed(&out);
    try open(&r, &w, &hops, .{ .name = .{ .host = "example.com", .port = 80 } });

    const expected = "CONNECT socks.lan:1080 HTTP/1.1\r\nHost: socks.lan:1080\r\n\r\n" ++
        [_]u8{ 5, 1, 0 } ++ [_]u8{ 5, 1, 0, 3, 11 } ++ "example.com" ++ [_]u8{ 0, 80 };
    try testing.expectEqualSlices(u8, expected, w.buffered());
}
