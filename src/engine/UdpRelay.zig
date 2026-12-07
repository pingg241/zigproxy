//! The UDP side of the relay. The platform hands over every datagram an
//! intercepted application sends, with where it was going; this decides
//! what happens to each flow (an application endpoint and a destination)
//! and carries it: through a socket of its own when going direct, or
//! through a SOCKS5 UDP association. Replies go back through the platform,
//! which delivers them as if from the far end.
//!
//! A flow lives in a session, and a session lives in its own task: it opens
//! the upstream side, then waits for replies until the flow has been quiet
//! for the configured idle time. Datagrams that arrive while it is still
//! opening wait in a small buffer; beyond that they are dropped, as UDP may.

const UdpRelay = @This();

const std = @import("std");
const Io = std.Io;
const net = Io.net;
const Allocator = std.mem.Allocator;
const core = @import("core");
const proto = @import("proto");
const Engine = @import("Engine.zig");
const Relay = @import("Relay.zig");
const dial = @import("dial.zig");

const Config = core.Config;
const pattern = core.pattern;
const socks5 = proto.socks5;
const log = std.log.scoped(.udp);

engine: *Engine,
replies: Replies,
gpa: Allocator,
/// Guards `sessions`, every session's state and `scratch`.
mutex: Io.Mutex = .init,
sessions: std.AutoHashMapUnmanaged(Key, *Session) = .empty,
tasks: Io.Group = .init,
/// Where a datagram for a SOCKS5 association is assembled.
scratch: [socks5.max_udp_header + max_datagram]u8 = undefined,

pub const max_datagram = 65535;

/// Delivers a reply to an application as if `peer` had sent it.
/// Implemented by each platform's interceptor.
pub const Replies = struct {
    ptr: *anyopaque,
    sendFn: *const fn (ptr: *anyopaque, io: Io, app: net.IpAddress, peer: net.IpAddress, payload: []const u8) void,

    pub fn send(r: Replies, io: Io, app: net.IpAddress, peer: net.IpAddress, payload: []const u8) void {
        r.sendFn(r.ptr, io, app, peer, payload);
    }
};

pub fn init(gpa: Allocator, engine: *Engine, replies: Replies) UdpRelay {
    return .{ .engine = engine, .replies = replies, .gpa = gpa };
}

/// Ends every flow.
pub fn deinit(u: *UdpRelay, io: Io) void {
    u.tasks.cancel(io);
    std.debug.assert(u.sessions.count() == 0);
    u.sessions.deinit(u.gpa);
}

/// Carries a datagram that `app` sent to `origin`. Never waits on the
/// network, so a platform can call it from its packet loop.
pub fn forward(u: *UdpRelay, io: Io, app: net.IpAddress, origin: Relay.Origin, payload: []const u8) void {
    const key: Key = .{ .app = pattern.ipFromAddress(app), .app_port = app.getPort(), .dst = origin.dst, .dst_port = origin.port };
    u.mutex.lockUncancelable(io);
    defer u.mutex.unlock(io);
    const entry = u.sessions.getOrPut(u.gpa, key) catch return log.warn("out of memory, dropping a datagram", .{});
    if (entry.found_existing) return u.send(io, entry.value_ptr.*, payload);

    const s = u.open(io, app, origin) catch {
        u.sessions.removeByPtr(entry.key_ptr);
        return log.warn("out of memory, dropping a datagram", .{});
    };
    entry.value_ptr.* = s;
    u.tasks.concurrent(io, serve, .{ u, io, s }) catch {
        u.sessions.removeByPtr(entry.key_ptr);
        s.destroy(u.gpa, u.engine);
        return log.warn("too busy, dropping a datagram", .{});
    };
    u.send(io, s, payload);
}

const Key = struct { app: pattern.Ip, app_port: u16, dst: pattern.Ip, dst_port: u16 };

const Session = struct {
    key: Key,
    app: net.IpAddress,
    dst: net.IpAddress,
    snap: *Engine.Snapshot,
    verdict: Config.Verdict,
    state: union(enum) { opening: Pending, open: Upstream, blocked },
    /// Awake-clock milliseconds of the last datagram either way.
    last_active_ms: std.atomic.Value(i64),
    buf: *[socks5.max_udp_header + max_datagram]u8,

    fn destroy(s: *Session, gpa: Allocator, engine: *Engine) void {
        engine.release(s.snap);
        gpa.destroy(s.buf);
        gpa.destroy(s);
    }

    fn touch(s: *Session, io: Io) void {
        s.last_active_ms.store(nowMs(io), .monotonic);
    }

    fn quietFor(s: *const Session, io: Io, idle: Io.Duration) bool {
        return nowMs(io) - s.last_active_ms.load(.monotonic) >= idle.toMilliseconds();
    }
};

/// Datagrams held while a session opens.
const Pending = struct {
    bytes: [4096]u8 = undefined,
    lens: [8]u16 = undefined,
    count: u8 = 0,
    used: u16 = 0,

    fn add(p: *Pending, payload: []const u8) bool {
        if (p.count == p.lens.len or payload.len > p.bytes.len - p.used) return false;
        @memcpy(p.bytes[p.used..][0..payload.len], payload);
        p.lens[p.count] = @intCast(payload.len);
        p.count += 1;
        p.used += @intCast(payload.len);
        return true;
    }
};

/// The far side of a flow, once open.
const Upstream = struct {
    socket: net.Socket,
    /// The proxy's control connection, for a SOCKS5 association.
    control: ?net.Stream,
    /// Where datagrams go: the destination, or the proxy's relay.
    to: net.IpAddress,

    fn close(up: Upstream, io: Io) void {
        up.socket.close(io);
        if (up.control) |c| c.close(io);
    }
};

/// Decides the flow and makes its session; it opens in its own task.
fn open(u: *UdpRelay, io: Io, app: net.IpAddress, origin: Relay.Origin) Allocator.Error!*Session {
    const s = try u.gpa.create(Session);
    errdefer u.gpa.destroy(s);
    const buf = try u.gpa.create([socks5.max_udp_header + max_datagram]u8);
    errdefer comptime unreachable;

    const snap = u.engine.acquire();
    var name: core.dns.Name = .{};
    const hint = u.engine.names.get(io, origin.dst, &name);
    const flow: core.rule.Flow = .{
        .transport = .udp,
        .dst = origin.dst,
        .port = origin.port,
        .exe = origin.exe,
        .host = if (hint) |h| h.name else null,
    };
    const decision = snap.config.decide(flow);
    log.info("{f}", .{Relay.Description{ .origin = origin, .flow = flow, .verdict = decision.verdict, .fallback = decision.fallback }});
    s.* = .{
        .key = .{ .app = pattern.ipFromAddress(app), .app_port = app.getPort(), .dst = origin.dst, .dst_port = origin.port },
        .app = app,
        .dst = pattern.toAddress(origin.dst, origin.port),
        .snap = snap,
        .verdict = decision.verdict,
        .state = if (decision.verdict == .block) .blocked else .{ .opening = .{} },
        .last_active_ms = .init(nowMs(io)),
        .buf = buf,
    };
    return s;
}

/// With the mutex held.
fn send(u: *UdpRelay, io: Io, s: *Session, payload: []const u8) void {
    switch (s.state) {
        .blocked => return,
        .opening => |*p| if (!p.add(payload)) return log.debug("{f}: still opening, datagram dropped", .{s.dst}),
        .open => |up| {
            const data = if (up.control == null) payload else wrap: {
                const n = socks5.encodeUdp(u.scratch[0..socks5.max_udp_header], s.key.dst, s.key.dst_port);
                @memcpy(u.scratch[n..][0..payload.len], payload);
                break :wrap u.scratch[0 .. n + payload.len];
            };
            up.socket.send(io, &up.to, data) catch |err| log.debug("{f}: {t}", .{ s.dst, err });
        },
    }
    s.touch(io);
}

/// The session's life: open, pass replies back until idle, close.
fn serve(u: *UdpRelay, io: Io, s: *Session) Io.Cancelable!void {
    defer u.finish(io, s);
    const idle: Io.Duration = .fromSeconds(s.snap.config.relay.udp_idle_timeout_s);
    if (s.state == .blocked) {
        while (true) {
            try io.sleep(idle, .awake);
            if (s.quietFor(io, idle)) return;
        }
    }

    const timeout: Io.Duration = .fromMilliseconds(s.snap.config.relay.handshake_timeout_ms);
    const up = dial.within(io, timeout, Upstream, openUpstream, .{ io, s.verdict, s.dst }, Upstream.close) catch |err| switch (err) {
        error.Canceled => |e| return e,
        else => return log.warn("{f}: {t}", .{ s.dst, err }),
    };
    u.mutex.lockUncancelable(io);
    const pending = s.state.opening;
    s.state = .{ .open = up };
    var offset: usize = 0;
    for (pending.lens[0..pending.count]) |len| {
        u.send(io, s, pending.bytes[offset..][0..len]);
        offset += len;
    }
    u.mutex.unlock(io);

    while (true) {
        const msg = up.socket.receiveTimeout(io, s.buf, .{ .duration = .{ .raw = idle, .clock = .awake } }) catch |err| switch (err) {
            error.Canceled => |e| return e,
            error.Timeout => if (s.quietFor(io, idle)) return else continue,
            else => return log.debug("{f}: {t}", .{ s.dst, err }),
        };
        const peer, const payload = if (up.control == null) .{ msg.from, msg.data } else unwrap: {
            if (!msg.from.eql(&up.to)) continue; // only the proxy's relay speaks for the far end
            const d = socks5.decodeUdp(msg.data) catch continue;
            break :unwrap .{ pattern.toAddress(d.ip, d.port), d.payload };
        };
        s.touch(io);
        u.replies.send(io, s.app, peer, payload);
    }
}

fn finish(u: *UdpRelay, io: Io, s: *Session) void {
    u.mutex.lockUncancelable(io);
    _ = u.sessions.remove(s.key);
    if (s.state == .open) s.state.open.close(io);
    u.mutex.unlock(io);
    s.destroy(u.gpa, u.engine);
}

pub const OpenError = dial.Error || net.IpAddress.BindError;

/// A socket of its own for a direct flow; for a proxied one, a SOCKS5
/// association whose relay address the proxy names.
fn openUpstream(io: Io, verdict: Config.Verdict, dst: net.IpAddress) OpenError!Upstream {
    switch (verdict) {
        .block => unreachable,
        .direct => return .{ .socket = try bindFor(io, dst), .control = null, .to = dst },
        .proxy => |p| {
            const hop = p.hops[0];
            const control = try dial.connect(io, try .of(hop.host, hop.port));
            errdefer control.close(io);
            var rbuf: [512]u8 = undefined;
            var reader = control.reader(io, &rbuf);
            var wbuf: [512]u8 = undefined;
            var writer = control.writer(io, &wbuf);
            const bound = socks5.associate(&reader.interface, &writer.interface, hop.auth) catch |err| return switch (err) {
                error.ReadFailed => reader.err.?,
                error.WriteFailed => writer.err.?,
                else => |e| e,
            };
            // An unspecified address means "where you reached me".
            const to = if (bound.ip == 0 or bound.ip == pattern.ipFromV4(@splat(0)))
                withPort(control.socket.address, bound.port)
            else
                pattern.toAddress(bound.ip, bound.port);
            return .{ .socket = try bindFor(io, to), .control = control, .to = to };
        },
    }
}

/// An ephemeral socket of `peer`'s family.
fn bindFor(io: Io, peer: net.IpAddress) net.IpAddress.BindError!net.Socket {
    const any: net.IpAddress = switch (peer) {
        .ip4 => .{ .ip4 = .unspecified(0) },
        .ip6 => .{ .ip6 = .unspecified(0) },
    };
    return any.bind(io, .{ .mode = .dgram });
}

fn withPort(a: net.IpAddress, port: u16) net.IpAddress {
    var b = a;
    b.setPort(port);
    return b;
}

fn nowMs(io: Io) i64 {
    return Io.Clock.awake.now(io).toMilliseconds();
}
