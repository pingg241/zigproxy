//! The translation table behind Windows interception. Like a NAT, it gives
//! every intercepted connection a port of its own on the relay's side, so
//! the peer the relay accepts identifies exactly one connection, whatever
//! source ports applications happen to share.
//!
//! Single-threaded, and allocation-free after `init`: the interceptor
//! serializes access. Times are whole seconds on a monotonic clock.

const Nat = @This();

const std = @import("std");
const ip = @import("core").ip;
const Endpoint = ip.Endpoint;
const TcpFlags = ip.TcpFlags;

/// An application's connection, as its own packets name it.
pub const Key = struct { app: Endpoint, dst: Endpoint };

pub const Options = struct {
    /// The relay-side ports: `first_port` and the `count - 1` after it.
    first_port: u16 = 1024,
    count: u16 = 65535 - 1024 + 1,
    /// How long a closed connection keeps its port, so late packets still
    /// translate and the relay's socket has left TIME_WAIT (Windows holds
    /// it 120 s by default).
    hold_s: u32 = 120,
    /// When every port is taken, connections silent this long are presumed
    /// gone (their close was never seen) and their ports reused.
    stale_s: u32 = 3600,
};

/// Where the relay's peer was going, and who opened the connection.
pub const Origin = struct { dst: Endpoint, pid: u32 };

const Slot = u16;
const none: Slot = std.math.maxInt(Slot);

const Entry = struct {
    key: Key = undefined,
    pid: u32 = 0,
    state: enum { free, open, closing } = .free,
    fin: packed struct { app: bool = false, relay: bool = false } = .{},
    /// The last packet while open; the close once closing.
    at_s: i64 = 0,
    /// The next entry in the queue this one is in.
    next: Slot = none,
};

/// A FIFO threaded through the entries. Free ports leave in the order they
/// were returned, so a port is reused as late as possible.
const Queue = struct {
    head: Slot = none,
    tail: Slot = none,

    fn push(q: *Queue, entries: []Entry, s: Slot) void {
        entries[s].next = none;
        if (q.tail == none) q.head = s else entries[q.tail].next = s;
        q.tail = s;
    }

    fn pop(q: *Queue, entries: []Entry) ?Slot {
        const s = q.head;
        if (s == none) return null;
        q.head = entries[s].next;
        if (q.head == none) q.tail = none;
        return s;
    }
};

options: Options,
entries: []Entry,
by_app: std.AutoArrayHashMapUnmanaged(Key, Slot),
free: Queue = .{},
/// Closed entries, in the order they closed: their holds end in that order.
closing: Queue = .{},

pub fn init(gpa: std.mem.Allocator, options: Options) std.mem.Allocator.Error!Nat {
    std.debug.assert(options.count > 0 and options.count < none);
    std.debug.assert(@as(u32, options.first_port) + options.count - 1 <= std.math.maxInt(u16));
    const entries = try gpa.alloc(Entry, options.count);
    errdefer gpa.free(entries);
    @memset(entries, .{});
    var by_app: @FieldType(Nat, "by_app") = .empty;
    try by_app.ensureTotalCapacity(gpa, options.count);
    var nat: Nat = .{ .options = options, .entries = entries, .by_app = by_app };
    for (0..options.count) |s| nat.free.push(entries, @intCast(s));
    return nat;
}

pub fn deinit(nat: *Nat, gpa: std.mem.Allocator) void {
    nat.by_app.deinit(gpa);
    gpa.free(nat.entries);
    nat.* = undefined;
}

/// A packet from the application: the relay-side port of its connection,
/// or null if it has none. A SYN that gets null starts one with `open`.
pub fn fromApp(nat: *Nat, now_s: i64, key: Key, flags: TcpFlags) ?u16 {
    const s = nat.by_app.get(key) orelse return null;
    // A new SYN on a closed connection's addresses is a new connection.
    if (flags.syn and !flags.ack and nat.entries[s].state == .closing) return null;
    nat.track(now_s, s, flags, .app);
    return nat.port(s);
}

/// A set of ports.
pub const Ports = std.StaticBitSet(1 << 16);

/// Before any connection: keeps `ports` out of use for a hold from `now_s`,
/// as if connections on them had just closed. The relay's sockets from an
/// earlier run can still be in TIME_WAIT there, and a SYN that reaches one
/// of those may go unanswered until the application gives up.
pub fn holdFirst(nat: *Nat, now_s: i64, ports: *const Ports) void {
    nat.free = .{};
    nat.closing = .{};
    for (nat.entries, 0..) |*e, i| {
        std.debug.assert(e.state == .free);
        const s: Slot = @intCast(i);
        if (ports.isSet(nat.port(s))) {
            e.* = .{ .key = nowhere, .state = .closing, .at_s = now_s };
            nat.closing.push(nat.entries, s);
        } else nat.free.push(nat.entries, s);
    }
}

/// The key of a port held for no connection: no packet has these addresses.
const nowhere: Key = .{ .app = .{ .addr = @splat(0), .port = 0 }, .dst = .{ .addr = @splat(0), .port = 0 } };

/// Gives a new connection its relay-side port.
pub fn open(nat: *Nat, now_s: i64, key: Key, pid: u32) error{Exhausted}!u16 {
    const s = nat.take(now_s) orelse return error.Exhausted;
    nat.entries[s] = .{ .key = key, .pid = pid, .state = .open, .at_s = now_s };
    // A closed connection on the same addresses keeps its port, unnamed.
    nat.by_app.putAssumeCapacity(key, s);
    return nat.port(s);
}

/// A packet from the relay to `peer`: the connection it belongs to.
pub fn fromRelay(nat: *Nat, now_s: i64, peer: Endpoint, flags: TcpFlags) ?Key {
    const s = nat.slotOf(peer) orelse return null;
    nat.track(now_s, s, flags, .relay);
    return nat.entries[s].key;
}

/// The connection the relay accepted from `peer`.
pub fn origin(nat: *const Nat, peer: Endpoint) ?Origin {
    const e = nat.entries[nat.slotOf(peer) orelse return null];
    return .{ .dst = e.key.dst, .pid = e.pid };
}

fn port(nat: *const Nat, s: Slot) u16 {
    return nat.options.first_port + s;
}

/// The relay sees each connection as coming from its destination's address
/// and its relay-side port.
fn slotOf(nat: *const Nat, peer: Endpoint) ?Slot {
    const s = std.math.sub(u16, peer.port, nat.options.first_port) catch return null;
    if (s >= nat.entries.len) return null;
    const e = nat.entries[s];
    if (e.state == .free or !std.mem.eql(u8, &e.key.dst.addr, &peer.addr)) return null;
    return s;
}

fn track(nat: *Nat, now_s: i64, s: Slot, flags: TcpFlags, from: enum { app, relay }) void {
    const e = &nat.entries[s];
    if (e.state == .closing) return; // the hold runs from the close
    e.at_s = now_s;
    switch (from) {
        .app => e.fin.app = e.fin.app or flags.fin,
        .relay => e.fin.relay = e.fin.relay or flags.fin,
    }
    if (flags.rst or (e.fin.app and e.fin.relay)) {
        e.state = .closing;
        nat.closing.push(nat.entries, s);
    }
}

fn take(nat: *Nat, now_s: i64) ?Slot {
    while (nat.closing.head != none) {
        const s = nat.closing.head;
        if (nat.entries[s].at_s + nat.options.hold_s > now_s) break;
        _ = nat.closing.pop(nat.entries);
        nat.release(s);
    }
    if (nat.free.head == none) {
        for (nat.entries, 0..) |e, s| {
            if (e.state == .open and e.at_s + nat.options.stale_s <= now_s) nat.release(@intCast(s));
        }
    }
    return nat.free.pop(nat.entries);
}

fn release(nat: *Nat, s: Slot) void {
    const key = nat.entries[s].key;
    if (nat.by_app.get(key) == s) _ = nat.by_app.swapRemove(key);
    nat.entries[s] = .{};
    nat.free.push(nat.entries, s);
}

// ------------------------------------------------------------------ tests ---

const testing = std.testing;

fn v4(bytes: [4]u8, p: u16) Endpoint {
    return .{ .addr = ip.mapped_prefix ++ bytes, .port = p };
}

const syn: TcpFlags = .{ .syn = true };
const ack: TcpFlags = .{ .ack = true };
const fin: TcpFlags = .{ .fin = true, .ack = true };
const rst: TcpFlags = .{ .rst = true };

const dst = v4(.{ 1, 1, 1, 1 }, 443);
const a: Key = .{ .app = v4(.{ 10, 0, 0, 2 }, 50000), .dst = dst };
/// The same source port on another local address.
const b: Key = .{ .app = v4(.{ 10, 0, 0, 3 }, 50000), .dst = dst };

fn relayPeer(key: Key, p: u16) Endpoint {
    return .{ .addr = key.dst.addr, .port = p };
}

test "connections sharing a source port get ports of their own" {
    var nat: Nat = try .init(testing.allocator, .{ .first_port = 2000, .count = 8 });
    defer nat.deinit(testing.allocator);

    try testing.expectEqual(null, nat.fromApp(0, a, syn));
    const pa = try nat.open(0, a, 7);
    const pb = try nat.open(0, b, 8);
    try testing.expect(pa != pb and pa >= 2000 and pb >= 2000);

    try testing.expectEqual(pa, nat.fromApp(1, a, ack));
    try testing.expectEqual(b, nat.fromRelay(1, relayPeer(b, pb), ack));
    try testing.expectEqual(Origin{ .dst = dst, .pid = 7 }, nat.origin(relayPeer(a, pa)));
    // The relay's peer must be the destination's address as well as the port.
    try testing.expectEqual(null, nat.origin(v4(.{ 9, 9, 9, 9 }, pa)));
    try testing.expectEqual(null, nat.origin(relayPeer(a, 1999)));
}

test "a retransmitted SYN keeps its port; a SYN after the close starts anew" {
    var nat: Nat = try .init(testing.allocator, .{ .count = 8 });
    defer nat.deinit(testing.allocator);

    const first = try nat.open(0, a, 1);
    try testing.expectEqual(first, nat.fromApp(1, a, syn));
    try testing.expectEqual(first, nat.fromApp(2, a, fin));
    try testing.expectEqual(a, nat.fromRelay(2, relayPeer(a, first), fin));
    // Closed: late packets still translate, a new SYN does not.
    try testing.expectEqual(first, nat.fromApp(3, a, ack));
    try testing.expectEqual(null, nat.fromApp(3, a, syn));
    const second = try nat.open(3, a, 1);
    try testing.expect(second != first);
    try testing.expectEqual(second, nat.fromApp(4, a, ack));
    // The old port still reaches the old connection until its hold ends.
    try testing.expectEqual(a, nat.fromRelay(4, relayPeer(a, first), ack));
}

test "a closed port returns to the pool only after its hold" {
    var nat: Nat = try .init(testing.allocator, .{ .count = 2, .hold_s = 120 });
    defer nat.deinit(testing.allocator);

    const pa = try nat.open(0, a, 1);
    _ = try nat.open(0, b, 1);
    const c: Key = .{ .app = v4(.{ 10, 0, 0, 4 }, 1), .dst = dst };
    try testing.expectError(error.Exhausted, nat.open(5, c, 1));

    _ = nat.fromRelay(10, relayPeer(a, pa), rst);
    try testing.expectError(error.Exhausted, nat.open(129, c, 1));
    try testing.expectEqual(a, nat.fromRelay(129, relayPeer(a, pa), ack));
    try testing.expectEqual(pa, try nat.open(130, c, 1));
    try testing.expectEqual(null, nat.fromApp(130, a, ack));
    try testing.expectEqual(c, nat.fromRelay(130, relayPeer(c, pa), ack));
}

test "ports are reused as late as possible" {
    var nat: Nat = try .init(testing.allocator, .{ .first_port = 100, .count = 3, .hold_s = 0 });
    defer nat.deinit(testing.allocator);

    try testing.expectEqual(100, try nat.open(0, a, 1));
    _ = nat.fromApp(0, a, rst);
    try testing.expectEqual(101, try nat.open(1, b, 1));
    _ = nat.fromApp(1, b, rst);
    const c: Key = .{ .app = v4(.{ 10, 0, 0, 4 }, 1), .dst = dst };
    try testing.expectEqual(102, try nat.open(2, c, 1));
    try testing.expectEqual(100, try nat.open(3, a, 1));
}

test "ports an earlier run left in use are held first" {
    var nat: Nat = try .init(testing.allocator, .{ .first_port = 100, .count = 3, .hold_s = 120 });
    defer nat.deinit(testing.allocator);
    var used: Ports = .initEmpty();
    used.set(100);
    used.set(5000); // not one of ours
    nat.holdFirst(0, &used);

    try testing.expectEqual(101, try nat.open(0, a, 1));
    try testing.expectEqual(102, try nat.open(0, b, 1));
    const c: Key = .{ .app = v4(.{ 10, 0, 0, 4 }, 1), .dst = dst };
    try testing.expectError(error.Exhausted, nat.open(119, c, 1));
    try testing.expectEqual(100, try nat.open(120, c, 1));
}

test "when every port is taken, connections silent too long give theirs up" {
    var nat: Nat = try .init(testing.allocator, .{ .count = 2, .stale_s = 3600 });
    defer nat.deinit(testing.allocator);

    const pa = try nat.open(0, a, 1);
    _ = try nat.open(0, b, 1);
    _ = nat.fromApp(1000, b, ack);
    const c: Key = .{ .app = v4(.{ 10, 0, 0, 4 }, 1), .dst = dst };
    try testing.expectError(error.Exhausted, nat.open(3599, c, 1));
    try testing.expectEqual(pa, try nat.open(3600, c, 1));
    try testing.expectEqual(null, nat.fromApp(3600, a, ack));
}
