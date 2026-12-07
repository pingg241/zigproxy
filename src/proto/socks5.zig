//! SOCKS5 client (RFC 1928, RFC 1929 username/password).
//!
//! Each phase (method negotiation, authentication, request) is sent only
//! after the previous one is answered, as RFC 1928 lays out. Pipelining them
//! saves round trips but strict servers drop such clients.

const std = @import("std");
const Io = std.Io;
const core = @import("core");
const pattern = core.pattern;
const tunnel = @import("tunnel.zig");

const Target = tunnel.Target;
const Error = tunnel.Error;
const Auth = core.Config.Endpoint.Auth;

const version = 5;

const Method = enum(u8) { none = 0, password = 2, unacceptable = 0xff, _ };
const Command = enum(u8) { connect = 1, udp_associate = 3 };
const AddressType = enum(u8) { ip4 = 1, name = 3, ip6 = 4, _ };

/// The address the proxy reports it bound for the request.
pub const Bound = struct { ip: pattern.Ip, port: u16 };

pub fn connect(r: *Io.Reader, w: *Io.Writer, target: Target, auth: ?Auth) Error!Bound {
    return request(r, w, .connect, target, auth);
}

/// Opens a UDP relay. Datagrams go to the returned address (when it is the
/// unspecified address, to the proxy's own address), wrapped by `encodeUdp`.
/// The association lives as long as this control connection.
pub fn associate(r: *Io.Reader, w: *Io.Writer, auth: ?Auth) Error!Bound {
    return request(r, w, .udp_associate, .{ .ip = .{ .ip = pattern.ipFromV4(@splat(0)), .port = 0 } }, auth);
}

fn request(r: *Io.Reader, w: *Io.Writer, command: Command, target: Target, auth: ?Auth) Error!Bound {
    const method: Method = if (auth != null) .password else .none;
    try w.writeAll(&.{ version, 1, @backingInt(method) });
    try w.flush();
    const choice = try r.takeArray(2);
    if (choice[0] != version) return error.ProtocolViolation;
    switch (@as(Method, @fromBackingInt(choice[1]))) {
        .unacceptable => return error.AuthRejected,
        else => |m| if (m != method) return error.ProtocolViolation,
    }

    if (auth) |a| {
        try w.writeAll(&.{ 1, @intCast(a.username.len) });
        try w.writeAll(a.username);
        try w.writeByte(@intCast(a.password.len));
        try w.writeAll(a.password);
        try w.flush();
        const status = try r.takeArray(2);
        if (status[0] != 1) return error.ProtocolViolation;
        if (status[1] != 0) return error.AuthRejected;
    }

    try w.writeAll(&.{ version, @backingInt(command), 0 });
    try writeAddress(w, target);
    try w.flush();
    const reply = try r.takeArray(3);
    if (reply[0] != version or reply[2] != 0) return error.ProtocolViolation;
    try replyError(reply[1]);
    return readBound(r);
}

fn replyError(code: u8) tunnel.HandshakeError!void {
    return switch (code) {
        0 => {},
        2 => error.NotAllowed,
        3, 4, 6 => error.TargetUnreachable,
        5 => error.TargetRefused,
        else => error.ProxyFailure,
    };
}

fn writeAddress(w: *Io.Writer, target: Target) Io.Writer.Error!void {
    switch (target) {
        .ip => |a| {
            var bytes: [16]u8 = undefined;
            std.mem.writeInt(u128, &bytes, a.ip, .big);
            if (pattern.isV4(a.ip)) {
                try w.writeByte(@backingInt(AddressType.ip4));
                try w.writeAll(bytes[12..]);
            } else {
                try w.writeByte(@backingInt(AddressType.ip6));
                try w.writeAll(&bytes);
            }
        },
        .name => |n| {
            try w.writeAll(&.{ @backingInt(AddressType.name), @intCast(n.host.len) });
            try w.writeAll(n.host);
        },
    }
    try w.writeInt(u16, target.port(), .big);
}

fn readBound(r: *Io.Reader) Error!Bound {
    const ip: pattern.Ip = switch (@as(AddressType, @fromBackingInt(@intCast(try r.takeByte())))) {
        .ip4 => pattern.ipFromV4((try r.takeArray(4)).*),
        .ip6 => pattern.ipFromV6((try r.takeArray(16)).*),
        .name => blk: { // a name we cannot use to send anything; skip it
            try r.discardAll(try r.takeByte());
            break :blk 0;
        },
        _ => return error.ProtocolViolation,
    };
    return .{ .ip = ip, .port = try r.takeInt(u16, .big) };
}

// ---------------------------------------------------------------- UDP -----

/// Largest header `encodeUdp` writes: RSV, FRAG, ATYP, IPv6 address, port.
pub const max_udp_header = 3 + 1 + 16 + 2;

/// Writes the relay header for a datagram to `ip:port` into `buf` and returns
/// its length; the payload follows it.
pub fn encodeUdp(buf: *[max_udp_header]u8, ip: pattern.Ip, port: u16) usize {
    var w: Io.Writer = .fixed(buf);
    w.writeAll(&.{ 0, 0, 0 }) catch unreachable;
    writeAddress(&w, .{ .ip = .{ .ip = ip, .port = port } }) catch unreachable;
    return w.end;
}

pub const Datagram = struct { ip: pattern.Ip, port: u16, payload: []const u8 };

/// Splits a datagram from the relay into its source and payload. Fragments
/// and name-addressed datagrams are not supported and are rejected.
pub fn decodeUdp(datagram: []const u8) error{ProtocolViolation}!Datagram {
    var r: Io.Reader = .fixed(datagram);
    const head = r.takeArray(3) catch return error.ProtocolViolation;
    if (head[2] != 0) return error.ProtocolViolation; // fragment
    const bound = readBound(&r) catch return error.ProtocolViolation;
    if (bound.ip == 0) return error.ProtocolViolation;
    return .{ .ip = bound.ip, .port = bound.port, .payload = r.buffered() };
}

// ------------------------------------------------------------------ tests ---

const testing = std.testing;

const Lockstep = @import("Lockstep.zig");

fn expectExchange(target: Target, auth: ?Auth, steps: []const Lockstep.Step) !Bound {
    var peer: Lockstep = undefined;
    peer.init(steps);
    const bound = try connect(&peer.reader, &peer.writer, target, auth);
    try peer.expectDone();
    try testing.expectEqual(@as(usize, 0), peer.reader.bufferedLen()); // nothing of the tunnel was eaten
    return bound;
}

test "connect without authentication, one phase at a time" {
    const bound = try expectExchange(.{ .ip = .{ .ip = pattern.parseIp("93.184.216.34").?, .port = 443 } }, null, &.{
        .{ .expect = &.{ 5, 1, 0 }, .reply = &.{ 5, 0 } },
        .{ .expect = &.{ 5, 1, 0, 1, 93, 184, 216, 34, 1, 187 }, .reply = &.{ 5, 0, 0, 1, 10, 0, 0, 1, 0x1f, 0x90 } },
    });
    try testing.expectEqual(pattern.parseIp("10.0.0.1").?, bound.ip);
    try testing.expectEqual(@as(u16, 8080), bound.port);
}

test "connect by name with username and password" {
    _ = try expectExchange(.{ .name = .{ .host = "a.io", .port = 80 } }, .{ .username = "u", .password = "pw" }, &.{
        .{ .expect = &.{ 5, 1, 2 }, .reply = &.{ 5, 2 } },
        .{ .expect = &.{ 1, 1, 'u', 2, 'p', 'w' }, .reply = &.{ 1, 0 } },
        .{ .expect = &.{ 5, 1, 0, 3, 4, 'a', '.', 'i', 'o', 0, 80 }, .reply = &([_]u8{ 5, 0, 0, 4 } ++ @as([16]u8, @splat(0)) ++ [_]u8{ 0, 0 }) },
    });
}

test "refusals map to errors" {
    const target: Target = .{ .name = .{ .host = "x", .port = 1 } };
    const cases = [_]struct { []const u8, ?Auth, anyerror }{
        .{ &.{ 5, 0xff }, null, error.AuthRejected },
        .{ &.{ 5, 2, 1, 1 }, .{ .username = "u", .password = "p" }, error.AuthRejected },
        .{ &.{ 5, 0, 5, 5, 0, 1, 0, 0, 0, 0, 0, 0 }, null, error.TargetRefused },
        .{ &.{ 5, 0, 5, 4, 0, 1, 0, 0, 0, 0, 0, 0 }, null, error.TargetUnreachable },
        .{ &.{ 5, 0, 5, 2, 0, 1, 0, 0, 0, 0, 0, 0 }, null, error.NotAllowed },
        .{ &.{ 4, 0 }, null, error.ProtocolViolation },
        .{ &.{ 5, 2 }, null, error.ProtocolViolation },
        .{ &.{ 5, 0, 5 }, null, error.EndOfStream },
    };
    for (cases) |c| {
        var r: Io.Reader = .fixed(c[0]);
        var out: [64]u8 = undefined;
        var w: Io.Writer = .fixed(&out);
        try testing.expectError(c[2], connect(&r, &w, target, c[1]));
    }
}

test "UDP header round trip" {
    var buf: [max_udp_header]u8 = undefined;
    const ip = pattern.parseIp("2001:db8::7").?;
    const n = encodeUdp(&buf, ip, 53);
    try testing.expectEqual(@as(usize, 22), n);
    var datagram: [max_udp_header + 2]u8 = undefined;
    @memcpy(datagram[0..n], buf[0..n]);
    @memcpy(datagram[n..][0..2], "hi");
    const d = try decodeUdp(datagram[0 .. n + 2]);
    try testing.expectEqual(ip, d.ip);
    try testing.expectEqual(@as(u16, 53), d.port);
    try testing.expectEqualStrings("hi", d.payload);
    try testing.expectError(error.ProtocolViolation, decodeUdp(&.{ 0, 0, 1, 1, 0, 0, 0, 0, 0, 0 }));
    try testing.expectError(error.ProtocolViolation, decodeUdp(&.{ 0, 0 }));
}
