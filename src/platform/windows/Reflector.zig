//! What Windows interception does with each diverted packet, apart from
//! WinDivert itself. A new connection is reflected back into the host as if
//! its destination had sent it to the relay, from the relay-side port `Nat`
//! gives it; the relay's answers are reflected back the same way:
//!
//!   app    A:a ──▶ D:d       becomes  D:p ──▶ A:relay
//!   relay  A:relay ──▶ D:p   becomes  D:d ──▶ A:a
//!
//! Both rewritten packets are injected inbound (loopback packets stay
//! outbound: that is how Windows delivers them).

const Reflector = @This();

const std = @import("std");
const ip = @import("core").ip;
const Packet = ip.Packet;
const Nat = @import("Nat.zig");

nat: Nat,
relay_port: u16,
/// Whether the relay listens on IPv6; IPv6 connections are not intercepted
/// otherwise.
relay_v6: bool,

pub const Verdict = enum {
    /// Send it on unchanged.
    pass,
    drop,
    /// It was rewritten in place; send it on, reflected.
    reflect,
    /// Answer the application with a reset (`ip.refuse`): no port is free
    /// for its new connection, and passing it on would bypass the rules.
    refuse,
};

/// Decides about a packet the driver diverted (never one this program
/// injected). `intercept.owner(key)` names the process a new connection is
/// intercepted for, or null to leave the connection alone; it must return
/// null for this process, whose own connections reach the destinations.
pub fn divert(r: *Reflector, now_s: i64, p: Packet, outbound: bool, loopback: bool, intercept: anytype) Verdict {
    if (p.protocol() != .tcp) return .pass;
    const src = p.src();
    const dst = p.dst();
    const flags = p.tcpFlags();
    // Only reflected packets may reach the relay from outside the host.
    if (!outbound) return if (dst.port == r.relay_port) .drop else .pass;

    if (src.port == r.relay_port) {
        const key = r.nat.fromRelay(now_s, dst, flags) orelse return .pass;
        rewrite(p, key.dst, key.app);
        return .reflect;
    }

    const key: Nat.Key = .{ .app = src, .dst = dst };
    const port = r.nat.fromApp(now_s, key, flags) orelse port: {
        // Connections opened before interception started go on as they were.
        if (!flags.syn or flags.ack) return .pass;
        if (dst.port == r.relay_port or (dst.isLoopback() and !loopback) or (!dst.isV4() and !r.relay_v6)) return .pass;
        const pid = intercept.owner(key) orelse return .pass;
        break :port r.nat.open(now_s, key, pid) catch return .refuse;
    };
    rewrite(p, .{ .addr = dst.addr, .port = port }, .{ .addr = src.addr, .port = r.relay_port });
    return .reflect;
}

fn rewrite(p: Packet, src: ip.Endpoint, dst: ip.Endpoint) void {
    p.setSrc(src);
    p.setDst(dst);
    p.fixChecksums();
}

// ------------------------------------------------------------------ tests ---

const testing = std.testing;
const Endpoint = ip.Endpoint;
const TcpFlags = ip.TcpFlags;

fn v4(bytes: [4]u8, port: u16) Endpoint {
    return .{ .addr = ip.mapped_prefix ++ bytes, .port = port };
}

/// A TCP packet with no payload, IPv4 or IPv6 as the endpoints are.
fn tcp(buf: *[60]u8, src: Endpoint, dst: Endpoint, flags: TcpFlags) Packet {
    buf.* = @splat(0);
    const header: usize = if (src.isV4()) 20 else 40;
    if (src.isV4()) {
        buf[0] = 0x45;
        buf[3] = 40;
        buf[9] = 6;
    } else {
        buf[0] = 0x60;
        buf[5] = 20;
        buf[6] = 6;
    }
    buf[header + 12] = 5 << 4;
    buf[header + 13] = @bitCast(flags);
    const p = Packet.parse(buf[0 .. header + 20]).?;
    p.setSrc(src);
    p.setDst(dst);
    p.fixChecksums();
    return p;
}

const Owners = struct {
    answer: ?u32 = 42,
    asked: usize = 0,
    fn owner(o: *Owners, _: Nat.Key) ?u32 {
        o.asked += 1;
        return o.answer;
    }
};

const app = v4(.{ 10, 0, 0, 2 }, 50000);
const site = v4(.{ 1, 1, 1, 1 }, 443);
const test_relay_port = 24010;

fn reflector(count: u16) !Reflector {
    return .{ .nat = try .init(testing.allocator, .{ .first_port = 1024, .count = count }), .relay_port = test_relay_port, .relay_v6 = false };
}

test "a connection runs through the relay and back" {
    var r = try reflector(16);
    defer r.nat.deinit(testing.allocator);
    var owners: Owners = .{};
    var buf: [60]u8 = undefined;

    var p = tcp(&buf, app, site, .{ .syn = true });
    try testing.expectEqual(.reflect, r.divert(0, p, true, false, &owners));
    const peer = p.src();
    try testing.expectEqual(v4(.{ 1, 1, 1, 1 }, 1024), peer);
    try testing.expectEqual(v4(.{ 10, 0, 0, 2 }, test_relay_port), p.dst());
    try testing.expectEqual(Nat.Origin{ .dst = site, .pid = 42 }, r.nat.origin(peer));

    // The relay accepts from `peer` and answers.
    p = tcp(&buf, p.dst(), peer, .{ .syn = true, .ack = true });
    try testing.expectEqual(.reflect, r.divert(0, p, true, false, &owners));
    try testing.expectEqual(site, p.src());
    try testing.expectEqual(app, p.dst());

    p = tcp(&buf, app, site, .{ .ack = true });
    try testing.expectEqual(.reflect, r.divert(1, p, true, false, &owners));
    try testing.expectEqual(peer, p.src());
    try testing.expectEqual(1, owners.asked);
}

test "connections nobody intercepts are left alone" {
    var r = try reflector(16);
    defer r.nat.deinit(testing.allocator);
    var owners: Owners = .{ .answer = null };
    var buf: [60]u8 = undefined;
    var original: [60]u8 = undefined;

    const cases = [_]struct { src: Endpoint, dst: Endpoint, flags: TcpFlags, outbound: bool = true }{
        // This process, or one that cannot be named.
        .{ .src = app, .dst = site, .flags = .{ .syn = true } },
        // Already open when interception started.
        .{ .src = app, .dst = site, .flags = .{ .ack = true } },
        // Loopback, while loopback is not intercepted.
        .{ .src = v4(.{ 127, 0, 0, 1 }, 5000), .dst = v4(.{ 127, 0, 0, 1 }, 8080), .flags = .{ .syn = true } },
        // Straight to the relay, or the relay to a peer it was not given.
        .{ .src = app, .dst = v4(.{ 10, 0, 0, 2 }, test_relay_port), .flags = .{ .syn = true } },
        .{ .src = v4(.{ 10, 0, 0, 2 }, test_relay_port), .dst = site, .flags = .{ .ack = true } },
        // IPv6, while the relay has no IPv6 socket.
        .{ .src = .{ .addr = @as([15]u8, @splat(0)) ++ [_]u8{2}, .port = 1 }, .dst = .{ .addr = [_]u8{0x20} ++ @as([15]u8, @splat(1)), .port = 443 }, .flags = .{ .syn = true } },
        // Inbound, not to the relay.
        .{ .src = site, .dst = app, .flags = .{ .ack = true }, .outbound = false },
    };
    for (cases) |c| {
        const p = tcp(&buf, c.src, c.dst, c.flags);
        original = buf;
        try testing.expectEqual(.pass, r.divert(0, p, c.outbound, false, &owners));
        try testing.expectEqualSlices(u8, &original, &buf);
    }
    try testing.expectEqual(1, owners.asked);
}

test "only reflected packets reach the relay from outside" {
    var r = try reflector(16);
    defer r.nat.deinit(testing.allocator);
    var owners: Owners = .{};
    var buf: [60]u8 = undefined;
    const p = tcp(&buf, site, v4(.{ 10, 0, 0, 2 }, test_relay_port), .{ .syn = true });
    try testing.expectEqual(.drop, r.divert(0, p, false, false, &owners));
}

test "loopback connections are reflected when asked for" {
    var r = try reflector(16);
    defer r.nat.deinit(testing.allocator);
    var owners: Owners = .{};
    var buf: [60]u8 = undefined;
    const p = tcp(&buf, v4(.{ 127, 0, 0, 1 }, 5000), v4(.{ 127, 0, 0, 2 }, 8080), .{ .syn = true });
    try testing.expectEqual(.reflect, r.divert(0, p, true, true, &owners));
    try testing.expectEqual(v4(.{ 127, 0, 0, 2 }, 1024), p.src());
    try testing.expectEqual(v4(.{ 127, 0, 0, 1 }, test_relay_port), p.dst());
}

test "with no port free a new connection is refused, not passed" {
    var r = try reflector(1);
    defer r.nat.deinit(testing.allocator);
    var owners: Owners = .{};
    var buf: [60]u8 = undefined;
    try testing.expectEqual(.reflect, r.divert(0, tcp(&buf, app, site, .{ .syn = true }), true, false, &owners));
    const other = v4(.{ 10, 0, 0, 2 }, 50001);
    try testing.expectEqual(.refuse, r.divert(0, tcp(&buf, other, site, .{ .syn = true }), true, false, &owners));
}

test "other protocols pass" {
    var r = try reflector(1);
    defer r.nat.deinit(testing.allocator);
    var owners: Owners = .{};
    var buf: [60]u8 = undefined;
    _ = tcp(&buf, app, site, .{ .syn = true });
    buf[9] = 17; // now UDP, 8-byte header
    try testing.expectEqual(.pass, r.divert(0, Packet.parse(&buf).?, true, false, &owners));
    try testing.expectEqual(0, owners.asked);
}
