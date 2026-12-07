//! The UDP side of the relay. The platform hands over every datagram an
//! intercepted application sends, with where it was going; this decides
//! what happens to each flow (an application endpoint and a destination)
//! and carries it: through a socket of its own when going direct, or
//! through a SOCKS5 UDP association. Replies go back through the platform,
//! which delivers them as if from the far end.
//!
//! A flow (its holder, endpoint and destination) is decided once, on its
//! first datagram; when an endpoint changes holder, the old holder's flows
//! end, so the new one neither inherits a verdict nor gets an answer meant
//! for the old. A blocked flow, or one whose far side just failed to open,
//! costs a slot in a small table and nothing more. Any other flow gets a session:
//! a bounded queue of outgoing datagrams and a task that opens the far side,
//! then sends what is queued and passes replies back until the flow has been
//! quiet for the idle time, or the proxy ends the association. `forward`
//! only queues, so no flow ever waits on another's network.

const std = @import("std");
const Io = std.Io;
const net = Io.net;
const Allocator = std.mem.Allocator;
const core = @import("core");
const proto = @import("proto");
const Engine = @import("Engine.zig");
const Relay = @import("Relay.zig");
const Monitor = @import("Monitor.zig");
const stream = @import("stream.zig");
const dial = @import("dial.zig");

const Config = core.Config;
const pattern = core.pattern;
const socks5 = proto.socks5;
const log = std.log.scoped(.udp);

pub const max_datagram = 65535;
/// How long a flow whose far side could not be opened waits to try again.
const retry_ms = 2000;

/// A relay whose platform delivers replies by a `Route` of its own: what it
/// noted about how to reach the application, from its latest datagram.
pub fn UdpRelay(comptime Route: type) type {
    return struct {
        const Self = @This();

        engine: *Engine,
        replies: Replies,
        gpa: Allocator,
        /// Guards `sessions`, `blocked`, `full` and every session's outbox.
        mutex: Io.Mutex = .init,
        sessions: std.AutoHashMapUnmanaged(Key, *Session) = .empty,
        blocked: Blocked = .{},
        /// Whether new flows are being turned away for want of a session; logged
        /// once each time it starts.
        full: bool = false,
        tasks: Io.Group = .init,

        /// Delivers a reply to an application as if `peer` had sent it.
        /// Implemented by each platform's interceptor.
        pub const Replies = struct {
            ptr: *anyopaque,
            sendFn: *const fn (ptr: *anyopaque, io: Io, route: Route, app: net.IpAddress, peer: net.IpAddress, payload: []const u8) void,

            pub fn send(r: Replies, io: Io, route: Route, app: net.IpAddress, peer: net.IpAddress, payload: []const u8) void {
                r.sendFn(r.ptr, io, route, app, peer, payload);
            }
        };

        pub fn init(gpa: Allocator, engine: *Engine, replies: Replies) Self {
            return .{ .engine = engine, .replies = replies, .gpa = gpa };
        }

        /// Ends every flow.
        pub fn deinit(u: *Self, io: Io) void {
            u.tasks.cancel(io);
            std.debug.assert(u.sessions.count() == 0);
            u.sessions.deinit(u.gpa);
        }

        /// Whether `port` belongs to one of the relay's own sockets, so that a
        /// platform passes what is sent to it instead of carrying it again.
        pub fn isOwnPort(u: *Self, io: Io, port: u16) bool {
            u.mutex.lockUncancelable(io);
            defer u.mutex.unlock(io);
            var it = u.sessions.valueIterator();
            while (it.next()) |s| if (s.*.port == port) return true;
            return false;
        }

        /// Carries a datagram that `app` sent to `origin`, which arrived by
        /// `route`. Never waits on the network, so a platform can call it
        /// from its packet loop.
        pub fn forward(u: *Self, io: Io, app: net.IpAddress, origin: Relay.Origin, route: Route, payload: []const u8) void {
            if (payload.len > max_datagram) return;
            const key: Key = .of(app, origin);
            const now = nowMs(io);
            u.mutex.lockUncancelable(io);
            defer u.mutex.unlock(io);
            if (u.sessions.get(key)) |s| {
                s.route = route;
                return s.queue(u.gpa, io, payload);
            }
            if (u.blocked.has(key, now)) return;
            u.endOtherHolders(io, key);

            const snap = u.engine.acquire();
            var name: core.dns.Name = .{};
            const seen = decide(u.engine, io, snap, origin, &name);
            const verdict = seen.decision.verdict;
            const limits = snap.config.relay;
            if (verdict == .block) {
                u.engine.release(snap);
                u.engine.monitor.ended(io, seen, false);
                return u.blocked.put(key, now + @as(i64, limits.udp_idle_timeout_s) * std.time.ms_per_s);
            }
            if (u.sessions.count() >= limits.udp_max_sessions) {
                u.engine.release(snap);
                if (!u.full) log.warn("{d} UDP flows are open, the most allowed; new ones are dropped until some close", .{limits.udp_max_sessions});
                u.full = true;
                return;
            }
            const s = u.open(io, key, app, route, snap, verdict) catch {
                u.engine.release(snap);
                return log.warn("out of memory, dropping a datagram", .{});
            };
            u.sessions.putNoClobber(u.gpa, key, s) catch {
                s.destroy(u.gpa, u.engine);
                return log.warn("out of memory, dropping a datagram", .{});
            };
            s.watched = u.engine.monitor.open(io, seen, &s.counters);
            u.tasks.concurrent(io, serve, .{ u, io, s }) catch {
                _ = u.sessions.remove(key);
                u.engine.monitor.close(io, s.watched, true);
                s.destroy(u.gpa, u.engine);
                return log.warn("too busy, dropping a datagram", .{});
            };
            s.queue(u.gpa, io, payload);
        }

        /// With the mutex held: ends the flows of anyone else who held `key`'s
        /// endpoint. Only on a flow's first datagram, so a busy flow never
        /// pays for the walk.
        fn endOtherHolders(u: *Self, io: Io, key: Key) void {
            var it = u.sessions.valueIterator();
            while (it.next()) |s| {
                const k = s.*.key;
                if (k.holder != key.holder and k.app == key.app and k.app_port == key.app_port) s.*.end(io);
            }
        }

        const Session = struct {
            key: Key,
            app: net.IpAddress,
            dst: net.IpAddress,
            /// As of the latest datagram; guarded by the relay's mutex.
            route: Route,
            snap: *Engine.Snapshot,
            verdict: Config.Verdict,
            /// Guarded by the relay's mutex.
            outbox: Outbox = .{},
            /// The local port of the session's socket once open, else 0.
            /// Guarded by the relay's mutex.
            port: u16 = 0,
            /// Bumped whenever a datagram is queued; the sending side waits on it.
            queued: std.atomic.Value(u32) = .init(0),
            /// Set when the endpoint has a new holder: nothing more is carried.
            ended: std.atomic.Value(bool) = .init(false),
            /// Awake-clock milliseconds of the last datagram either way.
            last_active_ms: std.atomic.Value(i64),
            /// Where replies are received.
            buf: *[socks5.max_udp_header + max_datagram]u8,
            /// Payload bytes carried each way, for the monitor.
            counters: stream.Counters = .{},
            watched: Monitor.Handle = .{ .slot = 0, .id = 0 },

            fn destroy(s: *Session, gpa: Allocator, engine: *Engine) void {
                s.outbox.free(gpa);
                engine.release(s.snap);
                gpa.destroy(s.buf);
                gpa.destroy(s);
            }

            /// With the relay's mutex held.
            fn queue(s: *Session, gpa: Allocator, io: Io, payload: []const u8) void {
                if (!s.outbox.push(gpa, payload)) return log.debug("{f}: send queue full, datagram dropped", .{s.dst});
                _ = s.queued.fetchAdd(1, .release);
                io.futexWake(u32, &s.queued.raw, 1);
            }

            /// Stops the session from carrying anything more; its task then
            /// finishes it.
            fn end(s: *Session, io: Io) void {
                if (s.ended.swap(true, .acq_rel)) return;
                _ = s.queued.fetchAdd(1, .release);
                io.futexWake(u32, &s.queued.raw, 1);
            }

            fn touch(s: *Session, io: Io) void {
                s.last_active_ms.store(nowMs(io), .monotonic);
            }

            fn quietFor(s: *const Session, io: Io, idle: Io.Duration) bool {
                return nowMs(io) - s.last_active_ms.load(.monotonic) >= idle.toMilliseconds();
            }
        };

        fn open(u: *Self, io: Io, key: Key, app: net.IpAddress, route: Route, snap: *Engine.Snapshot, verdict: Config.Verdict) Allocator.Error!*Session {
            const s = try u.gpa.create(Session);
            errdefer u.gpa.destroy(s);
            s.* = .{
                .key = key,
                .app = app,
                .dst = pattern.toAddress(key.dst, key.dst_port),
                .route = route,
                .snap = snap,
                .verdict = verdict,
                .last_active_ms = .init(nowMs(io)),
                .buf = try u.gpa.create([socks5.max_udp_header + max_datagram]u8),
            };
            return s;
        }

        /// The session's life: open the far side, then carry datagrams both ways
        /// until the flow goes quiet, its socket fails or the proxy ends the
        /// association, whichever comes first.
        fn serve(u: *Self, io: Io, s: *Session) Io.Cancelable!void {
            defer u.finish(io, s);
            const timeout: Io.Duration = .fromMilliseconds(s.snap.config.relay.handshake_timeout_ms);
            const up = dial.within(io, timeout, Upstream, openUpstream, .{ io, s.verdict, s.dst }, Upstream.close) catch |err| switch (err) {
                error.Canceled => |e| return e,
                else => return log.warn("{f}: {t}", .{ s.dst, err }),
            };
            defer up.close(io);
            u.mutex.lockUncancelable(io);
            s.port = up.socket.address.getPort();
            u.mutex.unlock(io);

            const End = union(enum) { quiet: Io.Cancelable!void, failed: Io.Cancelable!void, closed: Io.Cancelable!void };
            var slots: [3]End = undefined;
            var race: Io.Select(End) = .init(io, &slots);
            defer while (race.cancel()) |_| {};
            race.concurrent(.quiet, pump, .{ u, io, s, up }) catch return busy();
            race.concurrent(.failed, passReplies, .{ u, io, s, up }) catch return busy();
            if (up.control) |c| race.concurrent(.closed, awaitClose, .{ io, c }) catch return busy();
            switch (try race.await()) {
                .closed => log.debug("{f}: the proxy ended the association", .{s.dst}),
                .quiet => if (s.ended.load(.acquire)) log.debug("{f}: the application's endpoint changed hands", .{s.dst}),
                .failed => {},
            }
        }

        fn busy() void {
            log.warn("too busy to carry a UDP flow", .{});
        }

        /// Sends whatever is queued; returns once the flow has been quiet for the
        /// idle time, or has ended.
        fn pump(u: *Self, io: Io, s: *Session, up: Upstream) Io.Cancelable!void {
            const idle: Io.Duration = .fromSeconds(s.snap.config.relay.udp_idle_timeout_s);
            while (!s.ended.load(.acquire)) {
                const seen = s.queued.load(.acquire);
                u.mutex.lockUncancelable(io);
                var batch = s.outbox.take();
                u.mutex.unlock(io);
                defer batch.free(u.gpa);
                if (batch.len == 0) {
                    if (s.quietFor(io, idle)) return;
                    try io.futexWaitTimeout(u32, &s.queued.raw, seen, .{ .duration = .{ .raw = idle, .clock = .awake } });
                    continue;
                }
                for (batch.items[0..batch.len]) |item| {
                    try up.send(io, s.key, item);
                    _ = s.counters.sent.fetchAdd(item.len - Outbox.room, .monotonic);
                }
                s.touch(io);
            }
        }

        /// Hands every reply to the platform; returns if the socket fails.
        fn passReplies(u: *Self, io: Io, s: *Session, up: Upstream) Io.Cancelable!void {
            while (true) {
                const msg = up.socket.receive(io, s.buf) catch |err| switch (err) {
                    error.Canceled => |e| return e,
                    // What became of an earlier datagram (Windows reports these
                    // even on unconnected sockets); the socket is still fine.
                    error.PortUnreachable, error.ConnectionResetByPeer, error.MessageOversize => continue,
                    else => return log.debug("{f}: {t}", .{ s.dst, err }),
                };
                const peer, const payload = if (up.control == null) .{ msg.from, msg.data } else unwrap: {
                    if (!msg.from.eql(&up.to)) continue; // only the proxy's relay speaks for the far end
                    const d = socks5.decodeUdp(msg.data) catch continue;
                    break :unwrap .{ pattern.toAddress(d.ip, d.port), d.payload };
                };
                // As a NAT would, take answers from the destination only:
                // anything else is a stranger, and passing it on would make
                // the application believe the destination said it.
                if (!peer.eql(&s.dst)) {
                    log.debug("{f}: dropped a datagram from {f}", .{ s.dst, peer });
                    continue;
                }
                s.touch(io);
                u.mutex.lockUncancelable(io);
                const route = s.route;
                const ended = s.ended.load(.acquire);
                u.mutex.unlock(io);
                if (ended) return;
                // A proxy wraps DNS answers, so no sniffer sees them; this
                // one passed the check above, so learn from it here.
                if (up.control != null and s.dst.getPort() == 53) u.engine.observeDns(payload);
                _ = s.counters.received.fetchAdd(payload.len, .monotonic);
                u.replies.send(io, route, s.app, s.dst, payload);
            }
        }

        /// An association lasts only as long as its control connection
        /// (RFC 1928 §6), so its end, or any failure on it, ends the session.
        fn awaitClose(io: Io, control: net.Stream) Io.Cancelable!void {
            var buf: [64]u8 = undefined;
            var reader = control.reader(io, &buf);
            _ = reader.interface.discardRemaining() catch {};
            if (reader.err) |err| if (err == error.Canceled) return error.Canceled;
        }

        fn finish(u: *Self, io: Io, s: *Session) void {
            u.mutex.lockUncancelable(io);
            _ = u.sessions.remove(s.key);
            // Its far side could not be opened: rather than try again for
            // every datagram, drop the flow's for a moment, as if blocked.
            if (s.port == 0) u.blocked.put(s.key, nowMs(io) + retry_ms);
            const failed = s.port == 0;
            u.full = false;
            u.mutex.unlock(io);
            u.engine.monitor.close(io, s.watched, failed);
            s.destroy(u.gpa, u.engine);
        }
    };
}

const Key = struct {
    holder: u64,
    app: pattern.Ip,
    app_port: u16,
    dst: pattern.Ip,
    dst_port: u16,

    fn of(app: net.IpAddress, origin: Relay.Origin) Key {
        return .{ .holder = origin.holder, .app = pattern.ipFromAddress(app), .app_port = app.getPort(), .dst = origin.dst, .dst_port = origin.port };
    }
};

/// Recently blocked flows, so that a busy one is decided and logged once
/// per idle period rather than once per datagram, and flows whose far side
/// just failed to open. A flow that loses its slot to another is simply
/// decided again.
const Blocked = struct {
    slots: [len]Slot = @splat(.{}),

    const len = 256;
    const Slot = struct { key: Key = undefined, until_ms: i64 = 0 };

    fn has(b: *const Blocked, key: Key, now: i64) bool {
        const slot = &b.slots[index(key)];
        return slot.until_ms > now and std.meta.eql(slot.key, key);
    }

    fn put(b: *Blocked, key: Key, until_ms: i64) void {
        b.slots[index(key)] = .{ .key = key, .until_ms = until_ms };
    }

    fn index(key: Key) usize {
        var h: std.hash.Wyhash = .init(0);
        std.hash.autoHash(&h, key);
        return @intCast(h.final() % len);
    }
};

/// The flow's decision, with its host name in `name`.
fn decide(engine: *Engine, io: Io, snap: *Engine.Snapshot, origin: Relay.Origin, name: *core.dns.Name) Monitor.Info {
    const hint = engine.names.get(io, origin.dst, name);
    const flow: core.rule.Flow = .{
        .transport = .udp,
        .dst = origin.dst,
        .port = origin.port,
        .exe = origin.exe,
        .host = if (hint) |h| h.name else null,
    };
    const decision = snap.config.decide(flow);
    const desc: Relay.Description = .{ .origin = origin, .flow = flow, .verdict = decision.verdict, .fallback = decision.fallback };
    // Blocked, perhaps unexpectedly: say how to let it through.
    if (decision.fallback and decision.verdict == .block)
        log.warn("{f}. " ++ Config.udp_direct_hint, .{desc})
    else
        log.info("{f}", .{desc});
    snap.count(decision.rule);
    return .{ .udp = true, .pid = origin.pid, .dst = origin.dst, .port = origin.port, .exe = flow.exeName(), .host = flow.host, .decision = decision };
}

/// Datagrams on their way out, each copied with room in front for a SOCKS5
/// header. Bounded in count and bytes, though one of any size always fits.
const Outbox = struct {
    items: [16][]u8 = undefined,
    len: u8 = 0,
    bytes: u32 = 0,

    const max_bytes = 2 * max_datagram;
    const room = socks5.max_udp_header;

    fn push(o: *Outbox, gpa: Allocator, payload: []const u8) bool {
        if (o.len == o.items.len or o.bytes + payload.len > max_bytes) return false;
        const item = gpa.alloc(u8, room + payload.len) catch return false;
        @memcpy(item[room..], payload);
        o.items[o.len] = item;
        o.len += 1;
        o.bytes += @intCast(payload.len);
        return true;
    }

    fn take(o: *Outbox) Outbox {
        defer o.* = .{};
        return o.*;
    }

    fn free(o: *Outbox, gpa: Allocator) void {
        for (o.items[0..o.len]) |item| gpa.free(item);
        o.* = .{};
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

    /// Sends a queued datagram of the flow `key`, framed for the proxy if
    /// there is one.
    fn send(up: Upstream, io: Io, key: Key, item: []u8) Io.Cancelable!void {
        const data = if (up.control == null) item[Outbox.room..] else framed: {
            var head: [socks5.max_udp_header]u8 = undefined;
            const n = socks5.encodeUdp(&head, key.dst, key.dst_port);
            const at = Outbox.room - n;
            @memcpy(item[at..Outbox.room], head[0..n]);
            break :framed item[at..];
        };
        up.socket.send(io, &up.to, data) catch |err| switch (err) {
            error.Canceled => |e| return e,
            else => log.debug("{f}: {t}", .{ pattern.toAddress(key.dst, key.dst_port), err }),
        };
    }
};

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
