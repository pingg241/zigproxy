//! Windows interception: WinDivert diverts outbound TCP to this process,
//! and `Reflector` steers each new connection through the relay. Host names
//! are learned from DNS answers sniffed by a second, read-only handle.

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
const firewall = @import("firewall.zig");
const Options = @import("../root.zig").Options;

const log = std.log.scoped(.windows);

/// Reflected connections reach the relay at the address the application
/// used; the packet filter keeps everyone else out.
pub const relay_bind: engine.Relay.Bind = .any;

/// Large, long-lived and allocated once.
const gpa = std.heap.page_allocator;

divert: WinDivert.Handle,
dns: ?WinDivert.Handle,
/// Guards `reflector` and `table` between the packet loop and the relay.
mutex: Io.Mutex = .init,
reflector: Reflector,
table: owners.Table,
loopback: std.atomic.Value(bool),
/// Only processes this pattern names are intercepted, if set.
scope: ?[]const u8,
self_pid: u32,
buffers: *[2][WinDivert.mtu_max]u8,
/// Set when packets can no longer be moved.
failed: Io.Event = .unset,
/// Lets reflected connections past Windows Firewall, if it could be added.
firewall_rule: ?firewall.Rule,

pub const InitError = WinDivert.LoadError || WinDivert.OpenError || std.mem.Allocator.Error;
pub const RunError = error{InterceptionFailed} || Io.Cancelable;

pub fn init(io: Io, options: Options) InitError!Interceptor {
    const lib = try WinDivert.load();
    const buffers = try gpa.create([2][WinDivert.mtu_max]u8);
    errdefer gpa.destroy(buffers);
    var nat: Nat = try .init(gpa, .{});
    errdefer nat.deinit(gpa);

    // Outbound TCP, and anything arriving for the relay. Packets this
    // program injects are never diverted again.
    var filter_buf: [96]u8 = undefined;
    const filter = std.fmt.bufPrintSentinel(&filter_buf, "not impostor and tcp and (outbound or tcp.DstPort == {d})", .{options.relay_port}, 0) catch unreachable;
    const divert = try lib.open(filter, .network, 0, .{});
    // From here on every outbound TCP packet waits for `run`. Only now,
    // with the filter keeping out what was not reflected, is the relay
    // opened in the firewall; it is closed again before the filter goes.
    firewall.sweep(gpa, io);
    const rule = firewall.Rule.add(io, options.relay_port);
    const dns = lib.open("udp.SrcPort == 53", .network, 0, .{ .sniff = true, .recv_only = true }) catch |err| dns: {
        log.warn("not learning host names from DNS: {t}", .{err});
        break :dns null;
    };
    return .{
        .divert = divert,
        .dns = dns,
        .reflector = .{ .nat = nat, .relay_port = options.relay_port, .relay_v6 = options.relay_v6 },
        .table = .{ .gpa = gpa },
        .loopback = .init(options.loopback),
        .scope = options.scope,
        .self_pid = std.os.windows.GetCurrentProcessId(),
        .buffers = buffers,
        .firewall_rule = rule,
    };
}

/// Stops interception; connections still open through the relay are cut.
pub fn deinit(it: *Interceptor, io: Io) void {
    if (it.firewall_rule) |r| _ = r.remove(io);
    it.divert.close();
    if (it.dns) |d| d.close();
    it.reflector.nat.deinit(gpa);
    it.table.deinit();
    gpa.destroy(it.buffers);
    it.* = undefined;
}

pub fn setLoopback(it: *Interceptor, on: bool) error{}!void {
    it.loopback.store(on, .monotonic);
}

/// Moves packets, and learns host names, until canceled. Fails if packets
/// can no longer be moved: traffic then flows uninspected, so the caller
/// must not go on as if it were protected.
pub fn run(it: *Interceptor, io: Io, e: *engine.Engine) RunError!void {
    var loops: Io.Group = .init;
    defer loops.cancel(io);
    // The loops block in the driver, out of reach of cancelation: shutting
    // the handles down is what ends them.
    defer {
        it.divert.shutdown();
        if (it.dns) |d| d.shutdown();
    }
    loops.concurrent(io, divertLoop, .{ it, io }) catch {
        log.err("cannot move packets: no concurrency", .{});
        return error.InterceptionFailed;
    };
    if (it.dns) |d| loops.concurrent(io, sniffLoop, .{ d, &it.buffers[1], e }) catch
        log.warn("not learning host names: no concurrency", .{});
    try it.failed.wait(io);
    return error.InterceptionFailed;
}

fn divertLoop(it: *Interceptor, io: Io) void {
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
        const verdict = verdict: {
            it.mutex.lockUncancelable(io);
            defer it.mutex.unlock(io);
            const now = Io.Clock.awake.now(io).toSeconds();
            const seen: Reflector.Seen = .{ .outbound = addr.bits.outbound, .loopback = addr.bits.loopback };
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
                } });
                it.reflect(ip.refuse(p, &reset).bytes, &addr);
            },
        }
    }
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
    const pid = it.table.pid(key.app, key.dst) orelse return .unknown;
    var buf: [1024]u8 = undefined;
    const exe = if (it.scope != null) owners.exePath(pid, &buf) else "";
    const judged = Reflector.judge(pid, it.self_pid, it.scope, exe);
    if (judged == .excluded and judged.excluded == .unnamed)
        log.info("process {d} not intercepted: its executable cannot be read", .{pid});
    return judged;
}

fn sniffLoop(dns: WinDivert.Handle, buf: []u8, e: *engine.Engine) void {
    while (true) {
        var addr: WinDivert.Address = undefined;
        const bytes = dns.recv(buf, &addr) catch |err| switch (err) {
            error.Shutdown => return,
            error.Unexpected => return log.warn("stopped learning host names: WinDivert failed", .{}),
        };
        if (ip.udpPayload(bytes)) |msg| e.observeDns(msg);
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
