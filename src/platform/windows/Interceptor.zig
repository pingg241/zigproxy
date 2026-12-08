//! Windows interception: WinDivert diverts outbound TCP and UDP to this
//! process. `Reflector` steers each new TCP connection through the relay;
//! datagrams go to the UDP relay, whose replies are injected as if they had
//! arrived. Host names are learned from DNS answers sniffed by a second,
//! read-only handle.

const Interceptor = @This();

const std = @import("std");
const Io = std.Io;
const net = Io.net;
const core = @import("core");
const ip = core.ip;
const engine = @import("engine");
const WinDivert = @import("WinDivert.zig");
const Reflector = @import("Reflector.zig");
const Nat = @import("Nat.zig");
const owners = @import("owners.zig");
const Connects = @import("Connects.zig");
const firewall = @import("firewall.zig");
const udp = @import("udp.zig");
const Options = @import("../root.zig").Options;

const log = std.log.scoped(.windows);
const timing = engine.timing;

/// Reflected connections reach the relay at the address the application
/// used; the packet filter keeps everyone else out.
pub const relay_bind: engine.Relay.Bind = .any;

/// Large, long-lived and allocated once.
const gpa = std.heap.page_allocator;

/// How a reply reaches an application: the way its datagram left.
pub const UdpRoute = struct { if_idx: u32, sub_if_idx: u32, loopback: bool };
pub const UdpRelay = engine.UdpRelay(UdpRoute);

divert: WinDivert.Handle,
dns: ?WinDivert.Handle,
/// Reports each TCP `connect()` with the process making it, for `connects`.
sockets: ?WinDivert.Handle,
/// Who opened the latest connections, learned from `sockets`.
connects: *Connects,
/// Guards `reflector` and `table` between the packet loop and the relay.
mutex: Io.Mutex = .init,
reflector: Reflector,
table: owners.Table,
/// Only the packet loop uses it.
udp_owners: udp.Owners = .{},
/// Guards the third buffer, where replies are built.
reply_mutex: Io.Mutex = .init,
loopback: std.atomic.Value(bool),
/// Only processes this pattern names are intercepted, if set.
scope: ?[]const u8,
self_pid: u32,
/// For the packet loop, the DNS sniffer and replies.
buffers: *[3][WinDivert.mtu_max]u8,
/// Set when packets can no longer be moved.
failed: Io.Event = .unset,
/// The packet loop's, for timing what `owner` does.
io: Io = undefined,

pub const InitError = WinDivert.LoadError || WinDivert.OpenError || std.mem.Allocator.Error;
pub const RunError = error{InterceptionFailed} || Io.Cancelable;

pub fn init(io: Io, options: Options) InitError!Interceptor {
    const lib = try WinDivert.load();
    const buffers = try gpa.create([3][WinDivert.mtu_max]u8);
    errdefer gpa.destroy(buffers);
    var nat: Nat = try .init(gpa, .{});
    errdefer nat.deinit(gpa);
    var table: owners.Table = .{ .gpa = gpa };
    errdefer table.deinit();
    {
        // A relay of an earlier run may have left its sockets in TIME_WAIT.
        var used: Nat.Ports = .initEmpty();
        table.peersOf(options.relay_port, &used);
        nat.holdFirst(Io.Clock.awake.now(io).toSeconds(), &used);
        if (used.count() > 0) log.info("holding {d} relay-side ports an earlier run may still be using", .{used.count()});
    }

    // Before the filter: until `run` moves packets, everything it takes waits.
    firewall.sweep(gpa, io);
    // Outbound TCP and UDP, and TCP arriving for the relay. Packets this
    // program injects are never diverted again.
    var filter_buf: [128]u8 = undefined;
    const filter = std.fmt.bufPrintSentinel(&filter_buf, "not impostor and ((tcp and (outbound or tcp.DstPort == {d})) or (udp and outbound))", .{options.relay_port}, 0) catch unreachable;
    const divert = try lib.open(filter, .network, 0, .{});
    const dns = lib.open("udp.SrcPort == 53 or udp.DstPort == 53", .network, 0, .{ .sniff = true, .recv_only = true }) catch |err| dns: {
        log.warn("not learning host names from DNS: {t}", .{err});
        break :dns null;
    };
    const connects = try gpa.create(Connects);
    errdefer gpa.destroy(connects);
    connects.* = .{};
    const sockets = lib.open("tcp and event == CONNECT", .socket, 0, .{ .sniff = true, .recv_only = true }) catch |err| sockets: {
        log.warn("finding who opens each connection the slow way: {t}", .{err});
        break :sockets null;
    };
    return .{
        .divert = divert,
        .dns = dns,
        .sockets = sockets,
        .connects = connects,
        .reflector = .{ .nat = nat, .relay_port = options.relay_port, .relay_v6 = options.relay_v6 },
        .table = table,
        .loopback = .init(options.loopback),
        .scope = options.scope,
        .self_pid = std.os.windows.GetCurrentProcessId(),
        .buffers = buffers,
    };
}

/// Stops interception; connections still open through the relay are cut.
pub fn deinit(it: *Interceptor, _: Io) void {
    it.divert.close();
    if (it.dns) |d| d.close();
    if (it.sockets) |s| s.close();
    gpa.destroy(it.connects);
    it.reflector.nat.deinit(gpa);
    it.table.deinit();
    it.udp_owners.deinit(gpa);
    gpa.destroy(it.buffers);
    it.* = undefined;
}

pub fn setLoopback(it: *Interceptor, on: bool) error{}!void {
    it.loopback.store(on, .monotonic);
}

/// Moves packets, handing datagrams to `datagrams`, and learns host names,
/// until canceled. Fails if packets can no longer be moved: traffic then
/// flows uninspected, so the caller must not go on as if it were protected.
pub fn run(it: *Interceptor, io: Io, e: *engine.Engine, datagrams: *UdpRelay) RunError!void {
    var loops: Io.Group = .init;
    defer loops.cancel(io);
    // The loops block in the driver, out of reach of cancelation: shutting
    // the handles down is what ends them.
    defer {
        it.divert.shutdown();
        if (it.dns) |d| d.shutdown();
        if (it.sockets) |s| s.shutdown();
    }
    loops.concurrent(io, divertLoop, .{ it, io, datagrams }) catch {
        log.err("cannot move packets: no concurrency", .{});
        return error.InterceptionFailed;
    };
    if (it.dns) |d| loops.concurrent(io, sniffLoop, .{ d, &it.buffers[1], e }) catch
        log.warn("not learning host names: no concurrency", .{});
    if (it.sockets) |s| loops.concurrent(io, connectLoop, .{ s, io, it.connects }) catch
        log.warn("finding who opens each connection the slow way: no concurrency", .{});
    // Only with packets moving, and the filter keeping out what was not
    // reflected, is the relay opened in the firewall; it is closed again
    // before they stop. Neither is cut short by cancelation, so a rule is
    // never added and then forgotten.
    const rule = shielded(io, firewall.Rule.add, .{ io, it.reflector.relay_port });
    defer if (rule) |r| {
        _ = shielded(io, firewall.Rule.remove, .{ r, io });
    };
    try it.failed.wait(io);
    return error.InterceptionFailed;
}

fn shielded(io: Io, comptime f: anytype, args: anytype) @typeInfo(@TypeOf(f)).@"fn".return_type.? {
    const was = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(was);
    return @call(.auto, f, args);
}

fn divertLoop(it: *Interceptor, io: Io, datagrams: *UdpRelay) void {
    it.io = io;
    var reset: [60]u8 = undefined;
    while (true) {
        var addr: WinDivert.Address = undefined;
        const bytes = it.divert.recv(&it.buffers[0], &addr) catch |err| switch (err) {
            error.Shutdown => return,
            error.Unexpected => {
                log.err("WinDivert failed: no longer intercepting", .{});
                return it.failed.set(io);
            },
        };
        const p = ip.Packet.parse(bytes) orelse {
            it.send(bytes, &addr);
            continue;
        };
        const now = Io.Clock.awake.now(io).toSeconds();
        const seen: Reflector.Seen = .{ .outbound = addr.bits.outbound, .loopback = addr.bits.loopback };
        if (p.protocol() == .udp) {
            it.carry(io, now, p, seen, &addr, datagrams);
            continue;
        }
        const verdict = verdict: {
            const waiting = timing.now(io);
            it.mutex.lockUncancelable(io);
            defer it.mutex.unlock(io);
            const deciding = timing.now(io);
            timing.record(.divert_lock, deciding -| waiting);
            const flags = p.tcpFlags();
            defer timing.since(io, if (flags.syn and !flags.ack) .divert_syn else .divert_other, deciding);
            break :verdict it.reflector.divert(now, p, seen, it.loopback.load(.monotonic), it);
        };
        switch (verdict) {
            .pass => it.send(bytes, &addr),
            .drop => {},
            .reflect => it.reflect(p.bytes, &addr),
            .refuse => |why| {
                log.warn("refused a connection to {f} port {d}: {s}", .{ fmtEndpoint(p.dst()), p.dst().port, switch (why) {
                    .unknown_owner => "could not tell which process opened it",
                    .no_port => "no relay-side port free",
                    .no_ipv6_relay => "the relay could not listen on IPv6",
                } });
                it.reflect(ip.refuse(p, &reset).bytes, &addr);
            },
        }
    }
}

/// Hands a datagram to the UDP relay in place of sending it, unless it is
/// not one to carry or its sender is not intercepted.
fn carry(it: *Interceptor, io: Io, now: i64, p: ip.Packet, seen: Reflector.Seen, addr: *const WinDivert.Address, datagrams: *UdpRelay) void {
    if (!udp.wanted(p, seen, it.loopback.load(.monotonic))) return it.send(p.bytes, addr);
    const app = p.src();
    const dst = p.dst();
    // On this host it may be an answer to one of the relay's own sockets,
    // which must not be taken for a flow of the answering program's.
    if (seen.loopback and datagrams.isOwnPort(io, dst.port)) return it.send(p.bytes, addr);
    it.mutex.lockUncancelable(io);
    const known = it.udp_owners.get(gpa, now, app, it);
    it.mutex.unlock(io);
    const pid = switch (known.owner) {
        .process => |pid| pid,
        .excluded => return it.send(p.bytes, addr),
        .unknown => {
            if (known.fresh) log.info("dropping datagrams from port {d} to {f} port {d}: could not tell which process sent them", .{ app.port, fmtEndpoint(dst), dst.port });
            return;
        },
    };
    // The rest of the datagram is in fragments that cannot be told apart
    // from anyone else's; sending part of it would get round the rules.
    if (p.isFragment()) return log.debug("dropped a datagram from process {d} too large to carry unfragmented", .{pid});
    datagrams.forward(io, address(app), .{
        .dst = std.mem.readInt(u128, &dst.addr, .big),
        .port = dst.port,
        .pid = pid,
        .holder = pid,
        .exe = known.exe,
    }, .{ .if_idx = addr.data.network.if_idx, .sub_if_idx = addr.data.network.sub_if_idx, .loopback = seen.loopback }, p.payload());
}

/// For `udp.Owners`: who sends from `app`.
pub fn udpOwner(it: *Interceptor, app: ip.Endpoint, exe_buf: []u8) udp.Owners.Known {
    const pid = it.table.udpPid(app) orelse return .{ .owner = .unknown };
    const exe = owners.exePath(pid, exe_buf);
    return .{ .owner = Reflector.judge(pid, it.self_pid, it.scope, exe), .exe = exe };
}

/// Where the UDP relay's replies go.
pub fn replies(it: *Interceptor) UdpRelay.Replies {
    return .{ .ptr = it, .sendFn = deliver };
}

/// Builds a reply and injects it the way the application's datagram left,
/// reversed: inbound on the same interface (loopback stays outbound, as
/// Windows delivers it).
fn deliver(ptr: *anyopaque, io: Io, route: UdpRoute, app: net.IpAddress, peer: net.IpAddress, payload: []const u8) void {
    const it: *Interceptor = @ptrCast(@alignCast(ptr));
    it.reply_mutex.lockUncancelable(io);
    defer it.reply_mutex.unlock(io);
    const p = ip.udp(&it.buffers[2], .of(peer), .of(app), payload) orelse
        return log.debug("a reply of {d} bytes is too large to deliver", .{payload.len});
    var addr = std.mem.zeroes(WinDivert.Address);
    addr.bits.outbound = route.loopback;
    addr.bits.loopback = route.loopback;
    addr.bits.ipv6 = p.isV6();
    addr.bits.ip_checksum = true;
    addr.bits.udp_checksum = true;
    addr.data.network = .{ .if_idx = route.if_idx, .sub_if_idx = route.sub_if_idx };
    it.send(p.bytes, &addr);
}

fn address(e: ip.Endpoint) net.IpAddress {
    return core.pattern.toAddress(std.mem.readInt(u128, &e.addr, .big), e.port);
}

/// Injects a rewritten packet as arriving from the network. Loopback
/// packets stay outbound: Windows delivers them that way.
fn reflect(it: *Interceptor, bytes: []const u8, addr: *WinDivert.Address) void {
    addr.bits.outbound = addr.bits.loopback;
    addr.bits.ip_checksum = true;
    addr.bits.tcp_checksum = true;
    it.send(bytes, addr);
}

fn send(it: *Interceptor, bytes: []const u8, addr: *const WinDivert.Address) void {
    it.divert.send(bytes, addr) catch log.debug("a packet could not be injected", .{});
}

/// For `Reflector`: who opened a new connection.
pub fn owner(it: *Interceptor, key: Nat.Key) Reflector.Owner {
    const pid = it.ownerPid(key) orelse return .unknown;
    var buf: [1024]u8 = undefined;
    const naming = timing.now(it.io);
    const exe = if (it.scope != null) owners.exePath(pid, &buf) else "";
    timing.since(it.io, .owner_exe, naming);
    const judged = Reflector.judge(pid, it.self_pid, it.scope, exe);
    if (judged == .excluded and judged.excluded == .unnamed)
        log.info("process {d} not intercepted: its executable cannot be read", .{pid});
    return judged;
}

/// For `Reflector`: counts what it noticed.
pub fn note(_: *Interceptor, n: Reflector.Note) void {
    timing.count(switch (n) {
        .syn_again => .syn_again,
        .relay_untracked => .relay_untracked,
        .rst_app => .rst_app,
        .rst_relay => .rst_relay,
    });
}

/// How long a SYN waits for its `connect()` to be reported before the TCP
/// table is read instead. The two come by different handles, so the SYN
/// can arrive first; reading the table takes far longer than this.
const connect_wait_ns = std.time.ns_per_ms;

fn ownerPid(it: *Interceptor, key: Nat.Key) ?u32 {
    const io = it.io;
    if (it.sockets != null) {
        const start = timing.now(io);
        if (it.connects.take(io, key.app, key.dst, start)) |pid| {
            timing.since(io, .owner_event, start);
            return pid;
        }
        while (timing.now(io) -| start < connect_wait_ns) {
            std.atomic.spinLoopHint();
            if (it.connects.take(io, key.app, key.dst, timing.now(io))) |pid| {
                timing.since(io, .owner_wait, start);
                return pid;
            }
        }
    }
    const reading = timing.now(io);
    defer timing.since(io, .owner_table, reading);
    return it.table.pid(key.app, key.dst);
}

/// Learns who opens each TCP connection as it is opened.
fn connectLoop(sockets: WinDivert.Handle, io: Io, connects: *Connects) void {
    // The socket layer carries no packet.
    var buf: [64]u8 = undefined;
    while (true) {
        var addr: WinDivert.Address = undefined;
        _ = sockets.recv(&buf, &addr) catch |err| switch (err) {
            error.Shutdown => return,
            error.Unexpected => return log.warn("finding who opens each connection the slow way: WinDivert failed", .{}),
        };
        const s = addr.data.socket;
        connects.learn(io, Connects.endpoint(s.local_addr, s.local_port), Connects.endpoint(s.remote_addr, s.remote_port), s.process_id, timing.now(io));
    }
}

fn sniffLoop(dns: WinDivert.Handle, buf: []u8, e: *engine.Engine) void {
    while (true) {
        var addr: WinDivert.Address = undefined;
        const bytes = dns.recv(buf, &addr) catch |err| switch (err) {
            error.Shutdown => return,
            error.Unexpected => return log.warn("stopped learning host names: WinDivert failed", .{}),
        };
        e.sniffed(bytes);
    }
}

/// The relay's view: where did the connection from `peer` mean to go?
pub fn origins(it: *Interceptor) engine.Relay.Origins {
    return .{ .ptr = it, .lookupFn = lookup };
}

fn lookup(ptr: *anyopaque, io: Io, peer: net.IpAddress, exe_buf: []u8) ?engine.Relay.Origin {
    const it: *Interceptor = @ptrCast(@alignCast(ptr));
    const o = o: {
        it.mutex.lockUncancelable(io);
        defer it.mutex.unlock(io);
        break :o it.reflector.nat.origin(.of(peer));
    } orelse return null;
    return .{
        .dst = std.mem.readInt(u128, &o.dst.addr, .big),
        .port = o.dst.port,
        .pid = o.pid,
        .exe = owners.exePath(o.pid, exe_buf),
    };
}

fn fmtEndpoint(e: ip.Endpoint) core.pattern.IpFormatter {
    return core.pattern.fmtIp(std.mem.readInt(u128, &e.addr, .big));
}
