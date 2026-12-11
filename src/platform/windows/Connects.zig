//! Who opened each new TCP connection, learned as `connect()` runs from
//! WinDivert's socket layer, so that a SYN seldom needs the system's whole
//! TCP table (some 10 ms to read when it is large). A fixed number of slots,
//! each holding the latest connection whose addresses hash to it: one that
//! is overwritten, taken already or too old is simply not found, and the
//! caller reads the table as before.

const Connects = @This();

const std = @import("std");
const Io = std.Io;
const core = @import("core");
const Endpoint = core.ip.Endpoint;

pub const slots = 4096;

/// How long after its `connect()` an entry may explain a SYN. The first
/// SYN follows within microseconds; a later one finds the connection
/// translated already and asks nobody. Short, so that a connection whose
/// SYN never came (left alone, say, as loopback) cannot be taken for a
/// later one between the same two ports.
pub const fresh_ns = std.time.ns_per_s;

const Entry = struct {
    app: Endpoint,
    dst: Endpoint,
    pid: u32,
    at_ns: u64,
    /// Not yet taken.
    live: bool,
};

mutex: Io.Mutex = .init,
entries: [slots]Entry = @splat(.{ .app = undefined, .dst = undefined, .pid = 0, .at_ns = 0, .live = false }),

/// `pid` opened a connection from `app` to `dst` at `now_ns`.
pub fn learn(c: *Connects, io: Io, app: Endpoint, dst: Endpoint, pid: u32, now_ns: u64) void {
    c.mutex.lockUncancelable(io);
    defer c.mutex.unlock(io);
    c.entries[slot(app, dst)] = .{ .app = app, .dst = dst, .pid = pid, .at_ns = now_ns, .live = true };
}

/// Who opened the connection from `app` to `dst`, if that was learned in
/// the last `fresh_ns`; each answer is given once.
pub fn take(c: *Connects, io: Io, app: Endpoint, dst: Endpoint, now_ns: u64) ?u32 {
    c.mutex.lockUncancelable(io);
    defer c.mutex.unlock(io);
    const e = &c.entries[slot(app, dst)];
    if (!e.live or !same(e.app, app) or !same(e.dst, dst)) return null;
    e.live = false;
    if (now_ns -| e.at_ns > fresh_ns) return null;
    return e.pid;
}

fn same(a: Endpoint, b: Endpoint) bool {
    return a.port == b.port and std.mem.eql(u8, &a.addr, &b.addr);
}

fn slot(app: Endpoint, dst: Endpoint) usize {
    var h: std.hash.Wyhash = .init(0);
    h.update(&app.addr);
    h.update(std.mem.asBytes(&app.port));
    h.update(&dst.addr);
    h.update(std.mem.asBytes(&dst.port));
    return @intCast(h.final() % slots);
}

/// An address as WinDivert's socket and flow layers give it: four 32-bit
/// words in host order, the least significant first, IPv4 mapped into IPv6.
pub fn endpoint(words: [4]u32, port: u16) Endpoint {
    const n: u128 = @as(u128, words[0]) | @as(u128, words[1]) << 32 | @as(u128, words[2]) << 64 | @as(u128, words[3]) << 96;
    var e: Endpoint = .{ .addr = undefined, .port = port };
    std.mem.writeInt(u128, &e.addr, n, .big);
    return e;
}

const testing = std.testing;

fn v4(a: [4]u8, port: u16) Endpoint {
    return .{ .addr = core.ip.mapped_prefix ++ a, .port = port };
}

test "a connection is found once, and only for its own addresses" {
    const io = testing.io;
    const c = try testing.allocator.create(Connects);
    defer testing.allocator.destroy(c);
    c.* = .{};
    const app = v4(.{ 127, 0, 0, 1 }, 50000);
    const dst = v4(.{ 93, 184, 216, 34 }, 443);
    c.learn(io, app, dst, 1234, 100);
    try testing.expectEqual(null, c.take(io, app, v4(.{ 93, 184, 216, 34 }, 80), 200));
    try testing.expectEqual(null, c.take(io, v4(.{ 127, 0, 0, 1 }, 50001), dst, 200));
    try testing.expectEqual(1234, c.take(io, app, dst, 200));
    try testing.expectEqual(null, c.take(io, app, dst, 300));
}

test "an old connection explains nothing" {
    const io = testing.io;
    const c = try testing.allocator.create(Connects);
    defer testing.allocator.destroy(c);
    c.* = .{};
    const app = v4(.{ 10, 0, 0, 2 }, 50000);
    const dst = v4(.{ 10, 0, 0, 3 }, 22);
    c.learn(io, app, dst, 7, 0);
    try testing.expectEqual(null, c.take(io, app, dst, fresh_ns + 1));
}

test "WinDivert's words make the address a packet carries" {
    // 192.168.1.20 mapped: ::ffff:c0a8:0114, least significant word first.
    const e = endpoint(.{ 0xc0a80114, 0x0000ffff, 0, 0 }, 8080);
    try testing.expect(e.isV4());
    try testing.expectEqualSlices(u8, &.{ 192, 168, 1, 20 }, e.addr[12..]);
    try testing.expectEqual(8080, e.port);
    const six = endpoint(.{ 1, 0, 0, 0x20010db8 }, 1);
    try testing.expectEqualSlices(u8, &([_]u8{ 0x20, 0x01, 0x0d, 0xb8 } ++ @as([11]u8, @splat(0)) ++ [_]u8{1}), &six.addr);
}
