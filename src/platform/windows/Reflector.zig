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
const core = @import("core");
const ip = core.ip;
const Packet = ip.Packet;
const Nat = @import("Nat.zig");

nat: Nat,
relay_port: u16,
/// Whether the relay listens on IPv6; IPv6 connections are not intercepted
/// otherwise.
relay_v6: bool,

pub const Verdict = union(enum) {
    /// Send it on unchanged.
    pass,
    drop,
    /// It was rewritten in place; send it on, reflected.
    reflect,
    /// Answer the application with a reset (`ip.refuse`): passing its new
    /// connection on could bypass the rules.
    refuse: enum { unknown_owner, no_port, no_ipv6_relay },
};

/// How the driver saw a packet.
pub const Seen = struct { outbound: bool, loopback: bool };

/// Who opened a new connection, as far as it can be told.
pub const Owner = union(enum) {
    /// Intercepted, for this process.
    process: u32,
    /// Left alone.
    excluded: enum {
        /// Its connections must reach their destinations.
        this_program,
        /// The idle process (0) and the kernel (4) own no application traffic.
        kernel,
        out_of_scope,
        /// Its executable cannot be read, so it is not shown to be in scope:
        /// these are protected system processes, which a scope leaves alone.
        unnamed,
    },
    /// Could not be told: the connection is refused.
    unknown,
};

/// Decides about a packet the driver diverted (never one this program
/// What `divert` tells `intercept.note`, for diagnosing.
pub const Note = enum { syn_again, relay_untracked, rst_app, rst_relay };

/// injected). `intercept.owner(key)` says who opened a new connection.
pub fn divert(r: *Reflector, now_s: i64, p: Packet, seen: Seen, with_loopback: bool, intercept: anytype) Verdict {
    if (p.protocol() != .tcp) return .pass;
    const src = p.src();
    const dst = p.dst();
    const flags = p.tcpFlags();
    // Only reflected packets may reach the relay from outside the host.
    if (!seen.outbound) return if (dst.port == r.relay_port) .drop else .pass;

    if (src.port == r.relay_port) {
        if (flags.rst) intercept.note(.rst_relay);
        const key = r.nat.fromRelay(now_s, dst, flags) orelse {
            intercept.note(.relay_untracked);
            return .pass;
        };
        rewrite(p, key.dst, key.app);
        return .reflect;
    }

    const key: Nat.Key = .{ .app = src, .dst = dst };
    if (flags.rst) intercept.note(.rst_app);
    const known = r.nat.fromApp(now_s, key, flags);
    if (known != null and flags.syn and !flags.ack) intercept.note(.syn_again);
    const port = known orelse port: {
        // Connections opened before interception started go on as they were.
        if (!flags.syn or flags.ack) return .pass;
        // To the relay itself: on this host, at the relay's port.
        if (seen.loopback and dst.port == r.relay_port) return .pass;
        if (dst.isLoopback() and !with_loopback) return .pass;
        const pid = switch (intercept.owner(key)) {
            .process => |pid| pid,
            .excluded => return .pass,
            .unknown => return .{ .refuse = .unknown_owner },
        };
        // With nowhere to reflect it, refused rather than let past the rules.
        if (!dst.isV4() and !r.relay_v6) return .{ .refuse = .no_ipv6_relay };
        break :port r.nat.open(now_s, key, pid) catch return .{ .refuse = .no_port };
    };
    rewrite(p, .{ .addr = dst.addr, .port = port }, .{ .addr = src.addr, .port = r.relay_port });
    return .reflect;
}

/// Who a connection from `pid`, running `exe` ("" if it cannot be read),
/// is intercepted for.
pub fn judge(pid: u32, self_pid: u32, scope: ?[]const u8, exe: []const u8) Owner {
    if (pid == self_pid) return .{ .excluded = .this_program };
    if (pid <= 4) return .{ .excluded = .kernel };
    const pattern = scope orelse return .{ .process = pid };
    if (exe.len == 0) return .{ .excluded = .unnamed };
    return if (core.rule.processMatches(pattern, exe)) .{ .process = pid } else .{ .excluded = .out_of_scope };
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
    answer: Owner = .{ .process = 42 },
    asked: usize = 0,
    fn owner(o: *Owners, _: Nat.Key) Owner {
        o.asked += 1;
        return o.answer;
    }
    fn note(_: *Owners, _: Note) void {}
};

const out: Seen = .{ .outbound = true, .loopback = false };
const out_local: Seen = .{ .outbound = true, .loopback = true };
const in: Seen = .{ .outbound = false, .loopback = false };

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
    try testing.expectEqual(Verdict.reflect, r.divert(0, p, out, false, &owners));
    const peer = p.src();
    try testing.expectEqual(v4(.{ 1, 1, 1, 1 }, 1024), peer);
    try testing.expectEqual(v4(.{ 10, 0, 0, 2 }, test_relay_port), p.dst());
    try testing.expectEqual(Nat.Origin{ .dst = site, .pid = 42 }, r.nat.origin(peer));

    // The relay accepts from `peer` and answers.
    p = tcp(&buf, p.dst(), peer, .{ .syn = true, .ack = true });
    try testing.expectEqual(Verdict.reflect, r.divert(0, p, out, false, &owners));
    try testing.expectEqual(site, p.src());
    try testing.expectEqual(app, p.dst());

    p = tcp(&buf, app, site, .{ .ack = true });
    try testing.expectEqual(Verdict.reflect, r.divert(1, p, out, false, &owners));
    try testing.expectEqual(peer, p.src());
    try testing.expectEqual(1, owners.asked);
}

test "connections nobody intercepts are left alone" {
    var r = try reflector(16);
    defer r.nat.deinit(testing.allocator);
    var owners: Owners = .{ .answer = .{ .excluded = .this_program } };
    var buf: [60]u8 = undefined;
    var original: [60]u8 = undefined;

    const cases = [_]struct { src: Endpoint, dst: Endpoint, flags: TcpFlags, seen: Seen = out }{
        // This process, or one that cannot be named.
        .{ .src = app, .dst = site, .flags = .{ .syn = true } },
        // Already open when interception started.
        .{ .src = app, .dst = site, .flags = .{ .ack = true } },
        // Loopback, while loopback is not intercepted.
        .{ .src = v4(.{ 127, 0, 0, 1 }, 5000), .dst = v4(.{ 127, 0, 0, 1 }, 8080), .flags = .{ .syn = true } },
        // Straight to the relay, or the relay to a peer it was not given.
        .{ .src = app, .dst = v4(.{ 10, 0, 0, 2 }, test_relay_port), .flags = .{ .syn = true }, .seen = out_local },
        .{ .src = v4(.{ 10, 0, 0, 2 }, test_relay_port), .dst = site, .flags = .{ .ack = true } },
        // Inbound, not to the relay.
        .{ .src = site, .dst = app, .flags = .{ .ack = true }, .seen = in },
    };
    for (cases) |c| {
        const p = tcp(&buf, c.src, c.dst, c.flags);
        original = buf;
        try testing.expectEqual(Verdict.pass, r.divert(0, p, c.seen, false, &owners));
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
    try testing.expectEqual(Verdict.drop, r.divert(0, p, in, false, &owners));
}

test "loopback connections are reflected when asked for" {
    var r = try reflector(16);
    defer r.nat.deinit(testing.allocator);
    var owners: Owners = .{};
    var buf: [60]u8 = undefined;
    const p = tcp(&buf, v4(.{ 127, 0, 0, 1 }, 5000), v4(.{ 127, 0, 0, 2 }, 8080), .{ .syn = true });
    try testing.expectEqual(Verdict.reflect, r.divert(0, p, out_local, true, &owners));
    try testing.expectEqual(v4(.{ 127, 0, 0, 2 }, 1024), p.src());
    try testing.expectEqual(v4(.{ 127, 0, 0, 1 }, test_relay_port), p.dst());
}

test "with no port free a new connection is refused, not passed" {
    var r = try reflector(1);
    defer r.nat.deinit(testing.allocator);
    var owners: Owners = .{};
    var buf: [60]u8 = undefined;
    try testing.expectEqual(Verdict.reflect, r.divert(0, tcp(&buf, app, site, .{ .syn = true }), out, false, &owners));
    const other = v4(.{ 10, 0, 0, 2 }, 50001);
    try testing.expectEqual(Verdict{ .refuse = .no_port }, r.divert(0, tcp(&buf, other, site, .{ .syn = true }), out, false, &owners));
}

test "without an IPv6 relay, an intercepted IPv6 connection is refused, not passed" {
    var r = try reflector(16);
    defer r.nat.deinit(testing.allocator);
    var buf: [60]u8 = undefined;
    const app6: Endpoint = .{ .addr = .{ 0x20, 0x01, 0x0d, 0xb8 } ++ @as([11]u8, @splat(0)) ++ .{2}, .port = 50000 };
    const site6: Endpoint = .{ .addr = .{ 0x20, 0x01, 0x0d, 0xb8 } ++ @as([11]u8, @splat(0)) ++ .{1}, .port = 443 };
    var owners: Owners = .{};
    try testing.expectEqual(Verdict{ .refuse = .no_ipv6_relay }, r.divert(0, tcp(&buf, app6, site6, .{ .syn = true }), out, false, &owners));
    // A process outside the scope is not ours to refuse.
    var others: Owners = .{ .answer = .{ .excluded = .out_of_scope } };
    try testing.expectEqual(Verdict.pass, r.divert(0, tcp(&buf, app6, site6, .{ .syn = true }), out, false, &others));
}

test "a connection whose owner cannot be told is refused, not passed" {
    var r = try reflector(16);
    defer r.nat.deinit(testing.allocator);
    var owners: Owners = .{ .answer = .unknown };
    var buf: [60]u8 = undefined;
    try testing.expectEqual(Verdict{ .refuse = .unknown_owner }, r.divert(0, tcp(&buf, app, site, .{ .syn = true }), out, false, &owners));
}

test "a remote service on the relay's port number is still intercepted" {
    var r = try reflector(16);
    defer r.nat.deinit(testing.allocator);
    var owners: Owners = .{};
    var buf: [60]u8 = undefined;
    const p = tcp(&buf, app, v4(.{ 1, 1, 1, 1 }, test_relay_port), .{ .syn = true });
    try testing.expectEqual(Verdict.reflect, r.divert(0, p, out, false, &owners));
}

test "who a connection is intercepted for" {
    const self = 1000;
    try testing.expectEqual(Owner{ .process = 7 }, judge(7, self, null, ""));
    try testing.expectEqual(Owner{ .excluded = .this_program }, judge(self, self, null, "C:\\zigproxy.exe"));
    try testing.expectEqual(Owner{ .excluded = .kernel }, judge(4, self, "curl.exe", ""));
    const scope = "curl.exe";
    try testing.expectEqual(Owner{ .process = 7 }, judge(7, self, scope, "C:\\Windows\\System32\\curl.exe"));
    try testing.expectEqual(Owner{ .excluded = .out_of_scope }, judge(7, self, scope, "C:\\Program Files\\app.exe"));
    try testing.expectEqual(Owner{ .excluded = .unnamed }, judge(7, self, scope, ""));
}

test "other protocols pass" {
    var r = try reflector(1);
    defer r.nat.deinit(testing.allocator);
    var owners: Owners = .{};
    var buf: [60]u8 = undefined;
    _ = tcp(&buf, app, site, .{ .syn = true });
    buf[9] = 17; // now UDP, 8-byte header
    try testing.expectEqual(Verdict.pass, r.divert(0, Packet.parse(&buf).?, out, false, &owners));
    try testing.expectEqual(0, owners.asked);
}
