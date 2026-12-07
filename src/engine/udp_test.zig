//! The UDP relay on loopback: real sockets, a real echo server and a mock
//! SOCKS5 association. Only the interception is faked: datagrams are handed
//! straight to the relay, and the replies it would deliver are collected.

const std = @import("std");
const Io = std.Io;
const net = Io.net;
const testing = std.testing;
const core = @import("core");
const mock = @import("mock");
const Engine = @import("Engine.zig");
const Relay = @import("Relay.zig");
/// The test's route is a number, to check that it comes back with replies.
const UdpRelay = @import("UdpRelay.zig").UdpRelay(u32);

const pattern = core.pattern;

/// Stands in for the platform: keeps every reply the relay delivers.
const Collected = struct {
    mutex: Io.Mutex = .init,
    count: std.atomic.Value(u32) = .init(0),
    replies: [16]Reply = undefined,

    const Reply = struct {
        route: u32,
        app: net.IpAddress,
        peer: net.IpAddress,
        bytes: [64]u8,
        len: usize,

        fn data(r: *const Reply) []const u8 {
            return r.bytes[0..r.len];
        }
    };

    fn send(ptr: *anyopaque, io: Io, route: u32, app: net.IpAddress, peer: net.IpAddress, payload: []const u8) void {
        const c: *Collected = @ptrCast(@alignCast(ptr));
        c.mutex.lockUncancelable(io);
        defer c.mutex.unlock(io);
        const n = c.count.load(.monotonic);
        if (n == c.replies.len) return;
        c.replies[n] = .{ .route = route, .app = app, .peer = peer, .bytes = undefined, .len = @min(payload.len, 64) };
        @memcpy(c.replies[n].bytes[0..c.replies[n].len], payload[0..c.replies[n].len]);
        c.count.store(n + 1, .release);
        io.futexWake(u32, &c.count.raw, std.math.maxInt(u32));
    }

    /// Waits up to `ms` for the `i`th reply.
    fn wait(c: *Collected, io: Io, i: u32, ms: i64) ?*const Reply {
        const deadline = Io.Clock.awake.now(io).toMilliseconds() + ms;
        while (true) {
            const n = c.count.load(.acquire);
            if (n > i) return &c.replies[i];
            const left = deadline - Io.Clock.awake.now(io).toMilliseconds();
            if (left <= 0) return null;
            io.futexWaitTimeout(u32, &c.count.raw, n, .{ .duration = .{ .raw = .fromMilliseconds(left), .clock = .awake } }) catch {};
        }
    }
};

const Harness = struct {
    io: Io,
    echo: mock.UdpEcho,
    echo_server: mock.UdpEcho.Running,
    proxy: mock.Proxy,
    proxy_server: mock.Proxy.Running,
    collected: Collected,
    engine: *Engine,
    relay: UdpRelay,

    /// `config` may use `$P` for the mock proxy's port; `kind` is its type.
    fn start(h: *Harness, config: []const u8, kind: mock.Proxy.Kind) !void {
        const io = testing.io;
        h.io = io;
        testing.log_level = .err;
        h.echo = .{ .banner = "re:" };
        try h.echo_server.start(io, &h.echo);
        errdefer h.echo_server.stop();
        h.proxy = .{ .kind = kind };
        try h.proxy_server.start(io, &h.proxy);
        errdefer h.proxy_server.stop();

        var port_buf: [8]u8 = undefined;
        const port = try std.fmt.bufPrint(&port_buf, "{d}", .{h.proxy_server.address().getPort()});
        var buf: [512]u8 = undefined;
        _ = std.mem.replace(u8, config, "$P", port, &buf);
        const json = buf[0..std.mem.replacementSize(u8, config, "$P", port)];
        var diag: core.Config.Diagnostic = .{};
        const parsed = core.Config.parse(testing.allocator, json, &diag) catch |e| {
            std.debug.print("{s}\n", .{diag.message()});
            return e;
        };
        h.engine = try .create(testing.allocator, io, parsed);
        h.collected = .{};
        h.relay = .init(testing.allocator, h.engine, .{ .ptr = &h.collected, .sendFn = Collected.send });
    }

    fn stop(h: *Harness) void {
        h.relay.deinit(h.io);
        h.engine.destroy();
        h.proxy_server.stop();
        h.echo_server.stop();
    }

    /// Hands over a datagram from `app_port` headed for the echo server.
    fn send(h: *Harness, app_port: u16, payload: []const u8) void {
        h.sendTo(app_port, h.echo_server.address(), payload);
    }

    fn sendTo(h: *Harness, app_port: u16, dst: net.IpAddress, payload: []const u8) void {
        h.sendAs(.{ .pid = 7, .exe = "/usr/bin/dig" }, app_port, dst, payload);
    }

    const Sender = struct { pid: u32, exe: []const u8 };

    /// From a process of the test's choosing, which holds the endpoint.
    fn sendAs(h: *Harness, sender: Sender, app_port: u16, dst: net.IpAddress, payload: []const u8) void {
        const app: net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = app_port } };
        const origin: Relay.Origin = .{ .dst = pattern.ipFromAddress(dst), .port = dst.getPort(), .pid = sender.pid, .holder = sender.pid, .exe = sender.exe };
        h.relay.forward(h.io, app, origin, app_port, payload);
    }

    fn sessions(h: *Harness) usize {
        h.relay.mutex.lockUncancelable(h.io);
        defer h.relay.mutex.unlock(h.io);
        return h.relay.sessions.count();
    }

    fn expectReply(h: *Harness, i: u32, app_port: u16, payload: []const u8) !*const Collected.Reply {
        const r = h.collected.wait(h.io, i, 5000) orelse return error.NoReply;
        try testing.expectEqual(app_port, r.app.getPort());
        try testing.expectEqualStrings(payload, r.data());
        return r;
    }

    /// Waits up to 5 s for the number of open sessions to reach `n`.
    fn waitForSessions(h: *Harness, n: usize) !void {
        var waited: u32 = 0;
        while (h.sessions() != n) : (waited += 1) {
            if (waited == 50) return error.SessionCount;
            try h.io.sleep(.fromMilliseconds(100), .awake);
        }
    }

    fn expectSilence(h: *Harness, i: u32) !void {
        try testing.expectEqual(null, h.collected.wait(h.io, i, 300));
    }
};

const direct =
    \\{"rules": [{"processes": ["dig"], "protocol": "udp", "localhost": true, "action": "direct"}]}
;

test "a direct flow is answered by the destination" {
    var h: Harness = undefined;
    try h.start(direct, .socks5);
    defer h.stop();
    h.send(5000, "ping");
    const r = try h.expectReply(0, 5000, "re:ping");
    try testing.expect(r.peer.eql(&h.echo_server.address()));
    try testing.expectEqual(@as(u32, 5000), r.route); // as the platform noted it
}

test "flows from different application ports stay apart" {
    var h: Harness = undefined;
    try h.start(direct, .socks5);
    defer h.stop();
    h.send(5001, "a");
    _ = try h.expectReply(0, 5001, "re:a");
    h.send(5002, "b");
    _ = try h.expectReply(1, 5002, "re:b");
    h.send(5001, "c"); // the first flow's session again
    _ = try h.expectReply(2, 5001, "re:c");
    try testing.expectEqual(@as(usize, 2), h.sessions());
}

test "a blocked flow goes nowhere" {
    var h: Harness = undefined;
    try h.start(
        \\{"rules": [{"processes": ["dig"], "protocol": "udp", "localhost": true, "action": "block"}]}
    , .socks5);
    defer h.stop();
    h.send(5000, "ping");
    h.send(5000, "ping");
    try h.expectSilence(0);
    try testing.expectEqual(@as(u32, 0), h.echo.received.load(.monotonic));
    try testing.expectEqual(@as(usize, 0), h.sessions()); // costs no session
}

test "only the destination answers for a flow, directly or through a proxy" {
    for ([_][]const u8{ direct, via_socks5 }) |config| {
        var h: Harness = undefined;
        try h.start(config, .socks5);
        defer h.stop();
        h.echo.stranger.store(true, .monotonic);
        h.send(5000, "ping");
        try h.expectSilence(0);
        try testing.expectEqual(@as(u32, 1), h.echo.received.load(.monotonic));
        h.echo.stranger.store(false, .monotonic);
        h.send(5000, "ping");
        _ = try h.expectReply(0, 5000, "re:ping");
    }
}

test "an endpoint that changes hands is decided again, and the old holder's flow ends" {
    var h: Harness = undefined;
    try h.start(
        \\{"rules": [{"processes": ["dig"], "protocol": "udp", "localhost": true, "action": "direct"},
        \\  {"processes": ["nc"], "protocol": "udp", "localhost": true, "action": "block"}]}
    , .socks5);
    defer h.stop();
    const dig: Harness.Sender = .{ .pid = 7, .exe = "/usr/bin/dig" };
    const nc: Harness.Sender = .{ .pid = 8, .exe = "/usr/bin/nc" };
    h.sendAs(dig, 5000, h.echo_server.address(), "a");
    _ = try h.expectReply(0, 5000, "re:a");
    // The port now belongs to nc, which may not send: its datagram is not
    // carried by dig's session, and that session ends.
    h.sendAs(nc, 5000, h.echo_server.address(), "b");
    try h.waitForSessions(0);
    try h.expectSilence(1);
    try testing.expectEqual(@as(u32, 1), h.echo.received.load(.monotonic));
    // Back to dig (a new socket on the same port): decided and carried anew.
    h.sendAs(dig, 5000, h.echo_server.address(), "c");
    _ = try h.expectReply(1, 5000, "re:c");
    try testing.expectEqual(@as(usize, 1), h.sessions());
}

const via_socks5 =
    \\{"proxies": [{"id": 1, "type": "socks5", "host": "127.0.0.1", "port": $P}],
    \\  "rules": [{"processes": ["dig"], "protocol": "udp", "localhost": true, "action": "proxy", "proxy": 1}]}
;

test "a proxied flow goes through a SOCKS5 association" {
    var h: Harness = undefined;
    try h.start(via_socks5, .socks5);
    defer h.stop();
    // Sent before the association is up: held, then delivered in order.
    h.send(5000, "1");
    h.send(5000, "2");
    h.send(5000, "3");
    for (0..3) |i| _ = try h.expectReply(@intCast(i), 5000, &.{ 'r', 'e', ':', '1' + @as(u8, @intCast(i)) });
    const r = h.collected.wait(h.io, 0, 0).?;
    try testing.expect(r.peer.eql(&h.echo_server.address()));
    var target: [64]u8 = undefined;
    var expect: [64]u8 = undefined;
    try testing.expectEqualStrings(try std.fmt.bufPrint(&expect, "{f}", .{h.echo_server.address()}), h.proxy.lastTarget(h.io, &target));
    try testing.expectEqual(@as(u32, 1), h.proxy.tunnels.load(.monotonic));
}

test "UDP a proxy cannot carry is blocked by default, or sent direct if configured" {
    const rules =
        \\  "proxies": [{"id": 1, "type": "http", "host": "127.0.0.1", "port": $P}],
        \\  "rules": [{"processes": ["dig"], "protocol": "udp", "localhost": true, "action": "proxy", "proxy": 1}]}
    ;
    {
        var h: Harness = undefined;
        try h.start("{\n" ++ rules, .http); // blocked unless set otherwise
        defer h.stop();
        h.send(5000, "ping");
        try h.expectSilence(0);
        try testing.expectEqual(@as(u32, 0), h.echo.received.load(.monotonic));
    }
    {
        var h: Harness = undefined;
        try h.start("{\"udp_fallback\": \"direct\",\n" ++ rules, .http);
        defer h.stop();
        h.send(5000, "ping");
        _ = try h.expectReply(0, 5000, "re:ping");
        try testing.expectEqual(@as(u32, 0), h.proxy.tunnels.load(.monotonic));
    }
}

test "the proxy ending an association ends the session; the next datagram opens another" {
    var h: Harness = undefined;
    try h.start(via_socks5, .socks5);
    defer h.stop();
    h.proxy.association_replies = 1;
    h.send(5000, "1");
    _ = try h.expectReply(0, 5000, "re:1");
    try h.waitForSessions(0);
    h.send(5000, "2");
    _ = try h.expectReply(1, 5000, "re:2");
    try testing.expectEqual(@as(u32, 2), h.proxy.tunnels.load(.monotonic));
}

test "a hung proxy holds up neither the caller nor other flows" {
    var silent: mock.Silent = .{};
    var hung: mock.Silent.Running = undefined;
    try hung.start(testing.io, &silent);
    defer hung.stop();
    var h: Harness = undefined;
    var config: [512]u8 = undefined;
    try h.start(try std.fmt.bufPrint(&config,
        \\{{"proxies": [{{"id": 1, "type": "socks5", "host": "127.0.0.1", "port": {d}}}],
        \\  "rules": [{{"processes": ["dig"], "protocol": "udp", "localhost": true, "action": "proxy", "proxy": 1}},
        \\            {{"processes": ["*"], "protocol": "udp", "localhost": true, "action": "direct"}}]}}
    , .{hung.address().getPort()}), .socks5);
    defer h.stop();
    const before = Io.Clock.awake.now(h.io).toMilliseconds();
    for (0..20) |_| h.send(5000, "stuck"); // its session waits on the handshake
    const app: net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 5001 } };
    const dst = h.echo_server.address();
    h.relay.forward(h.io, app, .{ .dst = pattern.ipFromAddress(dst), .port = dst.getPort(), .pid = 8, .exe = "/usr/bin/nc" }, 5001, "kept");
    try testing.expect(Io.Clock.awake.now(h.io).toMilliseconds() - before < 500);
    const r = h.collected.wait(h.io, 0, 2000) orelse return error.NoReply; // well within the 10 s handshake
    try testing.expectEqualStrings("re:kept", r.data());
    try testing.expectEqual(@as(usize, 2), h.sessions());
}

test "flows beyond the session limit are dropped until one closes" {
    var h: Harness = undefined;
    try h.start(
        \\{"relay": {"udp_idle_timeout_s": 1, "udp_max_sessions": 2},
        \\  "rules": [{"processes": ["dig"], "protocol": "udp", "localhost": true, "action": "direct"}]}
    , .socks5);
    defer h.stop();
    h.send(5001, "a");
    h.send(5002, "b");
    h.send(5003, "c"); // no room: dropped, not sent some other way
    _ = h.collected.wait(h.io, 1, 5000) orelse return error.NoReply;
    try h.expectSilence(2);
    try testing.expectEqual(@as(u32, 2), h.echo.received.load(.monotonic));
    try h.waitForSessions(0);
    h.send(5003, "c");
    _ = try h.expectReply(2, 5003, "re:c");
}

test "a quiet flow is closed, and the next datagram opens it again" {
    var h: Harness = undefined;
    try h.start(
        \\{"relay": {"udp_idle_timeout_s": 1},
        \\  "rules": [{"processes": ["dig"], "protocol": "udp", "localhost": true, "action": "direct"}]}
    , .socks5);
    defer h.stop();
    h.send(5000, "a");
    _ = try h.expectReply(0, 5000, "re:a");
    try testing.expectEqual(@as(usize, 1), h.sessions());
    try h.waitForSessions(0);
    h.send(5000, "b");
    _ = try h.expectReply(1, 5000, "re:b");
}

test "a proxy that cannot be reached loses only its own flow" {
    var h: Harness = undefined;
    try h.start(
        \\{"proxies": [{"id": 1, "type": "socks5", "host": "127.0.0.1", "port": 1}],
        \\  "rules": [{"processes": ["dig"], "protocol": "udp", "localhost": true, "action": "proxy", "proxy": 1},
        \\            {"processes": ["*"], "protocol": "udp", "localhost": true, "action": "direct"}]}
    , .socks5);
    defer h.stop();
    h.send(5000, "lost");
    // Another application's flow (the second rule) is unaffected.
    const app: net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 5001 } };
    const dst = h.echo_server.address();
    h.relay.forward(h.io, app, .{ .dst = pattern.ipFromAddress(dst), .port = dst.getPort(), .pid = 8, .exe = "/usr/bin/nc" }, 5001, "kept");
    _ = try h.expectReply(0, 5001, "re:kept");
    try h.waitForSessions(1);
    // Nor is the proxy tried again for every datagram.
    h.send(5000, "again");
    try testing.expectEqual(1, h.sessions());
}

test "names in DNS answers carried by a proxy are learned" {
    var h: Harness = undefined;
    try h.start(via_socks5, .socks5);
    defer h.stop();
    // The proxy hands everything to the echo server, which sends the
    // "query" back as is: here, an answer for a.test.
    h.proxy.upstream = h.echo_server.address();
    h.echo.banner = "";
    const answer = [_]u8{
        0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, // a response: 1 question, 1 answer
        1, 'a', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1, // a.test A IN
        0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 9, // A 192.0.2.9
    };
    const resolver: net.IpAddress = .{ .ip4 = .{ .bytes = .{ 203, 0, 113, 7 }, .port = 53 } };
    h.sendTo(5000, resolver, &answer);
    _ = h.collected.wait(h.io, 0, 5000) orelse return error.NoReply;
    var name: core.dns.Name = .{};
    const hint = h.engine.names.get(h.io, pattern.ipFromV4(.{ 192, 0, 2, 9 }), &name) orelse return error.NotLearned;
    try testing.expectEqualStrings("a.test", hint.name);
}
