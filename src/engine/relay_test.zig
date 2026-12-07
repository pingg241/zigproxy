//! End-to-end tests of the relay on loopback: real sockets, real handshakes,
//! mock proxies. Only the interception itself is faked: every connection the
//! relay accepts claims to be headed for the echo server.

const std = @import("std");
const Io = std.Io;
const net = Io.net;
const testing = std.testing;
const core = @import("core");
const mock = @import("mock");
const Engine = @import("Engine.zig");
const Relay = @import("Relay.zig");

const pattern = core.pattern;

/// Pretends every relayed connection was headed for `dst`.
const FixedOrigin = struct {
    origin: Relay.Origin,

    fn lookup(ptr: *anyopaque, _: Io, _: net.IpAddress, _: []u8) ?Relay.Origin {
        const self: *FixedOrigin = @ptrCast(@alignCast(ptr));
        return self.origin;
    }
};

/// A running relay with an echo server as every connection's destination.
const Harness = struct {
    io: Io,
    echo: mock.Echo,
    echo_server: mock.Echo.Running,
    origin: FixedOrigin,
    engine: *Engine,
    relay: Relay,
    listener: Relay.Listener,
    running: Io.Future(Io.Cancelable!void),

    /// `config` may use `$ECHO` for the echo server's port.
    fn start(h: *Harness, config_json: []const u8, banner: []const u8) !void {
        const io = testing.io;
        h.io = io;
        // Refusals and timeouts are what these tests provoke; keep them quiet.
        testing.log_level = .err;
        h.echo = .{ .banner = banner };
        try h.echo_server.start(io, &h.echo);
        errdefer h.echo_server.stop();
        const echo_addr = h.echo_server.address();
        h.origin = .{ .origin = .{ .dst = pattern.ipFromAddress(echo_addr), .port = echo_addr.getPort(), .pid = 42, .exe = "/usr/bin/curl" } };

        var diag: core.Config.Diagnostic = .{};
        const config = core.Config.parse(testing.allocator, config_json, &diag) catch |e| {
            std.debug.print("{s}\n", .{diag.message()});
            return e;
        };
        h.engine = try .create(testing.allocator, io, config);
        errdefer h.engine.destroy();
        h.relay = .{ .engine = h.engine, .origins = .{ .ptr = &h.origin, .lookupFn = FixedOrigin.lookup } };
        h.listener = try Relay.listen(io, 0, .loopback);
        errdefer h.listener.deinit(io);
        h.running = try io.concurrent(Relay.run, .{ &h.relay, io, &h.listener });
    }

    fn stop(h: *Harness) void {
        h.running.cancel(h.io) catch {};
        h.listener.deinit(h.io);
        h.engine.destroy();
        h.echo_server.stop();
    }

    fn connect(h: *Harness) !net.Stream {
        const addr: net.IpAddress = .{ .ip4 = .loopback(h.listener.port()) };
        return addr.connect(h.io, .{ .mode = .stream });
    }

    /// Sends `msg` through the relay and expects `expect` back. A refused or
    /// reset connection counts as receiving nothing.
    fn roundTrip(h: *Harness, msg: []const u8, expect: []const u8) !void {
        const conn = try h.connect();
        defer conn.close(h.io);
        var got: [256]u8 = undefined;
        var len: usize = 0;
        var w = conn.writer(h.io, &.{});
        if (w.interface.writeAll(msg)) {
            conn.shutdown(h.io, .send) catch {};
            while (len < got.len) {
                var data: [1][]u8 = .{got[len..]};
                const n = conn.read(h.io, &data) catch break;
                if (n == 0) break;
                len += n;
            }
        } else |_| {}
        try testing.expectEqualStrings(expect, got[0..len]);
    }
};

/// Formats a proxy definition pointing at a running mock.
fn proxyJson(buf: []u8, id: u32, kind: []const u8, addr: net.IpAddress, extra: []const u8) []const u8 {
    return std.fmt.bufPrint(buf, "{{\"id\":{d},\"name\":\"p{d}\",\"type\":\"{s}\",\"host\":\"127.0.0.1\",\"port\":{d}{s}}}", .{ id, id, kind, addr.getPort(), extra }) catch unreachable;
}

test "no rule: direct" {
    var h: Harness = undefined;
    try h.start("{}", "");
    defer h.stop();
    try h.roundTrip("hello", "hello");
}

test "a half-close reaches the destination and the answer comes back" {
    var h: Harness = undefined;
    try h.start("{}", "");
    defer h.stop();
    h.echo.after_eof = true;
    const io = h.io;
    const conn = try h.connect();
    defer conn.close(io);
    try @import("stream.zig").writeAll(io, conn, "request");
    try conn.shutdown(io, .send);
    var got: [32]u8 = undefined;
    var len: usize = 0;
    while (true) {
        var data: [1][]u8 = .{got[len..]};
        const n = try conn.read(io, &data);
        if (n == 0) break;
        len += n;
    }
    try testing.expectEqualStrings("request", got[0..len]);
}

test "block rule closes the connection" {
    var h: Harness = undefined;
    try h.start("{\"rules\":[{\"processes\":[\"curl\"],\"localhost\":true,\"action\":\"block\"}]}", "");
    defer h.stop();
    try h.roundTrip("hello", "");
}

test "SOCKS5 with credentials, asked by name" {
    const io = testing.io;
    var proxy: mock.Proxy = .{ .kind = .socks5, .username = "user", .password = "secret" };
    var server: mock.Proxy.Running = undefined;
    try server.start(io, &proxy);
    defer server.stop();

    var buf: [512]u8 = undefined;
    var cfg_buf: [1024]u8 = undefined;
    const cfg = try std.fmt.bufPrint(&cfg_buf, "{{\"proxies\":[{s}],\"rules\":[{{\"processes\":[\"curl\"],\"localhost\":true,\"action\":\"proxy\"}}]}}", .{
        proxyJson(&buf, 1, "socks5", server.address(), ",\"username\":\"user\",\"password\":\"secret\""),
    });
    var h: Harness = undefined;
    try h.start(cfg, "");
    defer h.stop();
    proxy.upstream = h.echo_server.address();
    h.engine.names.put(io, h.origin.origin.dst, "echo.test", 60);

    try h.roundTrip("through socks", "through socks");
    var target: [300]u8 = undefined;
    var expect: [64]u8 = undefined;
    try testing.expectEqualStrings(try std.fmt.bufPrint(&expect, "echo.test:{d}", .{h.origin.origin.port}), proxy.lastTarget(io, &target));
}

test "a name past its TTL chooses the rule; the proxy is given the address" {
    const io = testing.io;
    var proxy: mock.Proxy = .{ .kind = .socks5 };
    var server: mock.Proxy.Running = undefined;
    try server.start(io, &proxy);
    defer server.stop();

    var buf: [512]u8 = undefined;
    var cfg_buf: [1024]u8 = undefined;
    // Name rule first, then an explicit rule for when no name is known.
    const cfg = try std.fmt.bufPrint(&cfg_buf,
        \\{{"proxies":[{s}],"rules":[
        \\  {{"hosts":["echo.test"],"localhost":true,"action":"proxy"}},
        \\  {{"processes":["curl"],"localhost":true,"action":"block"}}]}}
    , .{proxyJson(&buf, 1, "socks5", server.address(), "")});
    var h: Harness = undefined;
    try h.start(cfg, "");
    defer h.stop();

    // No name observed: the name rule cannot match, the fallback blocks.
    try h.roundTrip("no name", "");

    h.engine.names.put(io, h.origin.origin.dst, "echo.test", 0);
    try h.roundTrip("stale name", "stale name");
    var target: [300]u8 = undefined;
    var expect: [64]u8 = undefined;
    try testing.expectEqualStrings(
        try std.fmt.bufPrint(&expect, "127.0.0.1:{d}", .{h.origin.origin.port}),
        proxy.lastTarget(io, &target),
    );
}

test "HTTP proxy rejecting credentials" {
    const io = testing.io;
    var proxy: mock.Proxy = .{ .kind = .http, .username = "user", .password = "right" };
    var server: mock.Proxy.Running = undefined;
    try server.start(io, &proxy);
    defer server.stop();

    var buf: [512]u8 = undefined;
    var cfg_buf: [1024]u8 = undefined;
    const cfg = try std.fmt.bufPrint(&cfg_buf, "{{\"proxies\":[{s}],\"rules\":[{{\"localhost\":true,\"action\":\"proxy\"}}]}}", .{
        proxyJson(&buf, 1, "http", server.address(), ",\"username\":\"user\",\"password\":\"wrong\""),
    });
    var h: Harness = undefined;
    try h.start(cfg, "");
    defer h.stop();
    proxy.upstream = h.echo_server.address();
    try h.roundTrip("nope", "");
    try testing.expectEqual(@as(u32, 0), proxy.tunnels.load(.monotonic));
}

test "chain HTTP -> SOCKS5, server speaks first, address sent when names are off" {
    const io = testing.io;
    var socks: mock.Proxy = .{ .kind = .socks5 };
    var socks_server: mock.Proxy.Running = undefined;
    try socks_server.start(io, &socks);
    defer socks_server.stop();
    var web: mock.Proxy = .{ .kind = .http, .upstream = socks_server.address() };
    var web_server: mock.Proxy.Running = undefined;
    try web_server.start(io, &web);
    defer web_server.stop();

    var b1: [512]u8 = undefined;
    var b2: [512]u8 = undefined;
    var cfg_buf: [1024]u8 = undefined;
    const cfg = try std.fmt.bufPrint(&cfg_buf,
        \\{{"proxies":[{s},{s},{{"id":3,"name":"chain","type":"chain","hops":[2,1],"send_domain":false}}],
        \\  "rules":[{{"processes":["/usr/*/curl"],"ports":["1-65535"],"localhost":true,"action":"proxy","proxy":3}}]}}
    , .{ proxyJson(&b1, 1, "socks5", socks_server.address(), ""), proxyJson(&b2, 2, "http", web_server.address(), "") });
    var h: Harness = undefined;
    try h.start(cfg, "220 ready\r\n");
    defer h.stop();
    h.engine.names.put(io, h.origin.origin.dst, "ignored.test", 60);

    try h.roundTrip("EHLO", "220 ready\r\nEHLO");
    var target: [300]u8 = undefined;
    var expect: [64]u8 = undefined;
    // The HTTP hop was asked for the SOCKS5 hop; the SOCKS5 hop for the echo address.
    try testing.expectEqualStrings(try std.fmt.bufPrint(&expect, "127.0.0.1:{d}", .{socks_server.address().getPort()}), web.lastTarget(io, &target));
    try testing.expectEqualStrings(try std.fmt.bufPrint(&expect, "127.0.0.1:{d}", .{h.origin.origin.port}), socks.lastTarget(io, &target));
}

test "a proxy that never answers is given up on" {
    const io = testing.io;
    var silent: mock.Silent = .{};
    var server: mock.Silent.Running = undefined;
    try server.start(io, &silent);
    defer server.stop();

    var buf: [512]u8 = undefined;
    var cfg_buf: [1024]u8 = undefined;
    const cfg = try std.fmt.bufPrint(&cfg_buf, "{{\"proxies\":[{s}],\"relay\":{{\"handshake_timeout_ms\":200}},\"rules\":[{{\"localhost\":true,\"action\":\"proxy\"}}]}}", .{
        proxyJson(&buf, 1, "socks5", server.address(), ""),
    });
    var h: Harness = undefined;
    try h.start(cfg, "");
    defer h.stop();
    const started = Io.Clock.awake.now(io);
    try h.roundTrip("x", "");
    const waited = started.durationTo(Io.Clock.awake.now(io)).toMilliseconds();
    try testing.expect(waited >= 150 and waited < 5000);
}

test "an idle connection is closed" {
    var h: Harness = undefined;
    try h.start("{\"relay\":{\"tcp_idle_timeout_s\":1}}", "");
    defer h.stop();
    const io = h.io;
    const conn = try h.connect();
    defer conn.close(io);
    try @import("stream.zig").writeAll(io, conn, "ping");
    var buf: [16]u8 = undefined;
    var data: [1][]u8 = .{&buf};
    try testing.expectEqual(@as(usize, 4), try conn.read(io, &data));
    // Nothing more moves, so the relay hangs up after about a second.
    const started = Io.Clock.awake.now(io);
    const n = conn.read(io, &data) catch 0;
    const waited = started.durationTo(Io.Clock.awake.now(io)).toMilliseconds();
    try testing.expectEqual(@as(usize, 0), n);
    try testing.expect(waited >= 800 and waited < 5000);
}

test "reload switches new connections to the new rules" {
    var h: Harness = undefined;
    try h.start("{\"rules\":[{\"localhost\":true,\"action\":\"block\"}]}", "");
    defer h.stop();
    try h.roundTrip("x", "");
    var diag: core.Config.Diagnostic = .{};
    try h.engine.reload(try .parse(testing.allocator, "{}", &diag));
    try h.roundTrip("x", "x");
}
