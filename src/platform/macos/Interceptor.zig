//! macOS interception with pf (see pf.zig): TCP connections are redirected
//! to the relay on loopback, pf says where each was going, and libproc says
//! which process made it (see procs.zig).
//!
//! What pf cannot do is left out rather than half done: UDP is not
//! intercepted, loopback destinations are not either, and the scope is a
//! user, not a set of processes. Host names are not learned, so rules by
//! name do not match and proxies are given addresses.

const Interceptor = @This();

const std = @import("std");
const Io = std.Io;
const net = Io.net;
const engine = @import("engine");
const Endpoint = @import("core").ip.Endpoint;
const pf = @import("pf.zig");
const procs = @import("procs.zig");
const Options = @import("../root.zig").Options;

const log = std.log.scoped(.macos);

/// pf redirects to 127.0.0.1 and ::1.
pub const relay_bind: engine.Relay.Bind = .loopback;
/// No datagram ever reaches it.
pub const UdpRelay = engine.UdpRelay(void);

filter: pf.Pf,
relay_port: u16,
/// One process walk at a time: the scratch is too large for every
/// connection's stack.
mutex: Io.Mutex = .init,
scratch: *procs.Scratch,

pub const InitError = pf.Pf.Error || error{ LoopbackUnsupported, InvalidScope, OutOfMemory };

pub fn init(io: Io, options: Options) InitError!Interceptor {
    if (options.loopback) {
        log.err("rules for loopback destinations cannot be carried on macOS", .{});
        return error.LoopbackUnsupported;
    }
    const who = try whom(options.scope);
    const scratch = try std.heap.page_allocator.create(procs.Scratch);
    errdefer std.heap.page_allocator.destroy(scratch);
    const p = try pf.Pf.start(io, std.heap.smp_allocator, options.relay_port, options.relay_v6, who);
    switch (who) {
        .all_but => log.info("intercepting TCP of every user but this one", .{}),
        .user => |u| log.info("intercepting TCP of user {s}", .{u}),
    }
    log.warn("UDP, and DNS names, are not intercepted on macOS", .{});
    return .{ .filter = p, .relay_port = options.relay_port, .scratch = scratch };
}

pub fn deinit(self: *Interceptor, io: Io) void {
    self.filter.stop(io);
    std.heap.page_allocator.destroy(self.scratch);
}

/// Every user's connections but ours, or one user's; never our own user's,
/// whose connections include the relay's and would come back to it.
fn whom(scope: ?[]const u8) error{InvalidScope}!pf.Who {
    const self = std.c.geteuid();
    const name = scope orelse return .{ .all_but = self };
    if (!pf.Who.valid(name)) {
        log.err("--scope must be a user name or number on macOS, not \"{s}\"", .{name});
        return error.InvalidScope;
    }
    if (uidOf(name) == self) {
        log.err("--scope cannot be this program's own user: its connections would loop", .{});
        return error.InvalidScope;
    }
    return .{ .user = name };
}

fn uidOf(name: []const u8) ?u32 {
    if (std.fmt.parseInt(u32, name, 10)) |uid| return uid else |_| {}
    var buf: [256:0]u8 = @splat(0); // valid() names are shorter
    @memcpy(buf[0..name.len], name);
    const entry = std.c.getpwnam(&buf) orelse return null;
    return entry.uid;
}

pub fn setLoopback(_: *Interceptor, on: bool) error{LoopbackUnsupported}!void {
    if (on) return error.LoopbackUnsupported;
}

pub fn replies(_: *Interceptor) UdpRelay.Replies {
    return .{ .ptr = undefined, .sendFn = noReplies };
}

fn noReplies(_: *anyopaque, _: Io, _: void, _: net.IpAddress, _: net.IpAddress, _: []const u8) void {}

/// pf works on its own; there is nothing to carry.
pub fn run(_: *Interceptor, _: Io, _: *engine.Engine, _: *UdpRelay) Io.Cancelable!void {}

pub fn origins(self: *Interceptor) engine.Relay.Origins {
    return .{ .ptr = self, .lookupFn = lookup };
}

fn lookup(ptr: *anyopaque, io: Io, peer: net.IpAddress, exe_buf: []u8) ?engine.Relay.Origin {
    const self: *Interceptor = @ptrCast(@alignCast(ptr));
    const relay: net.IpAddress = switch (peer) {
        .ip4 => .{ .ip4 = .loopback(self.relay_port) },
        .ip6 => .{ .ip6 = .loopback(self.relay_port) },
    };
    const dst = self.filter.originalDestination(peer, relay) orelse return null;
    // The application's socket still shows its own end and the original
    // destination; pf only rewrote the packets.
    const pid = pid: {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        break :pid procs.tcpOwner(self.scratch, peer, dst) orelse 0;
    };
    const to: Endpoint = .of(dst);
    return .{
        .dst = std.mem.readInt(u128, &to.addr, .big),
        .port = to.port,
        .pid = pid,
        .exe = if (pid == 0) "" else procs.exePath(pid, exe_buf),
    };
}
