//! The local TCP endpoint that intercepted connections are redirected to.
//! For each one it asks the platform where the application meant to go,
//! applies the rules, and joins the two ends: directly, through a proxy
//! chain, or not at all.

const Relay = @This();

const std = @import("std");
const Io = std.Io;
const net = Io.net;
const core = @import("core");
const Engine = @import("Engine.zig");
const Monitor = @import("Monitor.zig");
const dial = @import("dial.zig");
const stream = @import("stream.zig");
const timing = @import("timing.zig");
const proto_head_max = @import("proto").http.max_head_line;

const pattern = core.pattern;
const log = std.log.scoped(.relay);

engine: *Engine,
origins: Origins,

/// Where an intercepted connection was going, and who opened it.
pub const Origin = struct {
    dst: pattern.Ip,
    port: u16,
    pid: u32 = 0,
    /// For UDP, who holds the sending endpoint, as far as the platform can
    /// tell (Linux: the socket; Windows: the process). A new holder of an
    /// endpoint is decided afresh, and the old one's flows end.
    holder: u64 = 0,
    /// Full path of the executable; "" if unknown.
    exe: []const u8 = "",
};

/// Answers "where was this connection going?" for the peer address the relay
/// accepted it from. Implemented by each platform's interceptor.
pub const Origins = struct {
    ptr: *anyopaque,
    lookupFn: *const fn (ptr: *anyopaque, io: Io, peer: net.IpAddress, exe_buf: []u8) ?Origin,

    pub fn lookup(o: Origins, io: Io, peer: net.IpAddress, exe_buf: []u8) ?Origin {
        return o.lookupFn(o.ptr, io, peer, exe_buf);
    }
};

/// Where the relay listens: on loopback, or on every address for platforms
/// that deliver intercepted connections to the address the application
/// used (the platform then keeps everyone else out).
pub const Bind = enum { loopback, any };

/// The relay's listening sockets for IPv4 and, when available, IPv6.
pub const Listener = struct {
    v4: net.Server,
    v6: ?net.Server,

    /// The bound port (useful when 0 was asked for).
    pub fn port(l: *const Listener) u16 {
        return l.v4.socket.address.getPort();
    }

    pub fn deinit(l: *Listener, io: Io) void {
        l.v4.deinit(io);
        if (l.v6) |*s| s.deinit(io);
    }
};

pub fn listen(io: Io, port: u16, bind: Bind) net.IpAddress.ListenError!Listener {
    const v4_addr: net.IpAddress = .{ .ip4 = if (bind == .any) .unspecified(port) else .loopback(port) };
    var v4 = try v4_addr.listen(io, .{ .reuse_address = true });
    errdefer v4.deinit(io);
    const bound = v4.socket.address.getPort();
    const v6_addr: net.IpAddress = .{ .ip6 = if (bind == .any) .unspecified(bound) else .loopback(bound) };
    const v6 = v6_addr.listen(io, .{ .reuse_address = true }) catch |err| blk: {
        log.warn("not listening on IPv6: {t}", .{err});
        break :blk null;
    };
    return .{ .v4 = v4, .v6 = v6 };
}

/// Serves connections concurrently until canceled; every connection is torn
/// down before this returns.
pub fn run(relay: *Relay, io: Io, listener: *Listener) Io.Cancelable!void {
    var connections: Io.Group = .init;
    defer connections.cancel(io);
    if (listener.v6) |*s| connections.concurrent(io, acceptLoop, .{ relay, io, s, &connections }) catch
        log.warn("IPv6 relay unavailable: no concurrency", .{});
    try acceptLoop(relay, io, &listener.v4, &connections);
}

fn acceptLoop(relay: *Relay, io: Io, server: *net.Server, connections: *Io.Group) Io.Cancelable!void {
    while (true) {
        const app = server.accept(io) catch |err| switch (err) {
            error.Canceled => |e| return e,
            else => {
                log.warn("accept: {t}", .{err});
                continue;
            },
        };
        const accepted = timing.now(io);
        connections.concurrent(io, serve, .{ relay, io, app, accepted }) catch {
            timing.drop();
            log.warn("too busy, dropping a connection from port {d}", .{app.socket.address.getPort()});
            app.close(io);
        };
    }
}

fn serve(relay: *Relay, io: Io, app: net.Stream, accepted: u64) void {
    timing.since(io, .relay_start, accepted);
    timing.opened();
    defer timing.closed();
    defer app.close(io);
    var exe_buf: [1024]u8 = undefined;
    const looking = timing.now(io);
    const found = relay.origins.lookup(io, app.socket.address, &exe_buf);
    timing.since(io, .relay_lookup, looking);
    const origin = found orelse {
        log.warn("{f}: no original destination", .{app.socket.address});
        return;
    };

    const snap = relay.engine.acquire();
    defer relay.engine.release(snap);
    const config = &snap.config;

    var name: core.dns.Name = .{};
    const hint = relay.engine.names.get(io, origin.dst, &name);
    const flow: core.rule.Flow = .{
        .transport = .tcp,
        .dst = origin.dst,
        .port = origin.port,
        .exe = origin.exe,
        .host = if (hint) |h| h.name else null,
    };
    const decision = config.decide(flow);
    const desc: Description = .{ .origin = origin, .flow = flow, .verdict = decision.verdict, .fallback = decision.fallback };
    snap.count(decision.rule);
    const seen: Monitor.Info = .{ .udp = false, .pid = origin.pid, .dst = origin.dst, .port = origin.port, .exe = flow.exeName(), .host = flow.host, .decision = decision };
    const monitor = &relay.engine.monitor;

    if (decision.verdict == .block) {
        monitor.ended(io, seen, false);
        return log.info("{f}", .{desc});
    }

    var buffer: [proto_head_max]u8 = undefined;
    const timeout: Io.Duration = .fromMilliseconds(config.relay.handshake_timeout_ms);
    // A name past its TTL helps choose the rule, but the address the
    // application connected to stays the destination.
    var target = flow;
    if (hint) |h| if (!h.fresh) {
        target.host = null;
    };
    const dialing = timing.now(io);
    const dialed = dial.dialWithin(io, timeout, decision.verdict, target, &buffer);
    timing.since(io, .relay_dial, dialing);
    const upstream = dialed catch |err| {
        monitor.ended(io, seen, true);
        return log.warn("{f} (from port {d}): {t}", .{ desc, app.socket.address.getPort(), err });
    };
    defer upstream.stream.close(io);
    log.info("{f}", .{desc});

    var counters: stream.Counters = .{};
    const watched = monitor.open(io, seen, &counters);
    defer monitor.close(io, watched, false);
    if (upstream.early.len > 0) stream.writeAll(io, app, upstream.early) catch return;
    stream.pump(io, app, upstream.stream, .fromSeconds(config.relay.tcp_idle_timeout_s), &counters);
    log.debug("{f}: closed, {d} bytes sent, {d} received", .{ desc, counters.sent.raw, counters.received.raw });
}

/// "curl[4242] -> www.example.com:443 (93.184.216.34) via socks", with
/// "udp" after the arrow for a UDP flow.
pub const Description = struct {
    origin: Origin,
    flow: core.rule.Flow,
    verdict: core.Config.Verdict,
    /// The verdict is the UDP fallback for a proxy that cannot carry UDP.
    fallback: bool = false,

    pub fn format(d: Description, w: *Io.Writer) Io.Writer.Error!void {
        const name = d.flow.exeName();
        try w.print("{s}[{d}] -> {s}", .{ if (name.len > 0) name else "?", d.origin.pid, if (d.flow.transport == .udp) "udp " else "" });
        if (d.flow.host) |h| try w.print("{s}:{d} ({f})", .{ h, d.flow.port, pattern.fmtIp(d.flow.dst) }) else try w.print("{f}:{d}", .{ pattern.fmtIp(d.flow.dst), d.flow.port });
        switch (d.verdict) {
            .direct => try w.writeAll(" direct"),
            .block => try w.writeAll(" blocked"),
            .proxy => |p| try w.print(" via {s}", .{if (p.name.len > 0) p.name else "proxy"}),
        }
        if (d.fallback) try w.writeAll(" (its proxy cannot carry UDP)");
    }
};
