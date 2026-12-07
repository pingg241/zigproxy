//! State shared by every relayed connection: the routing configuration,
//! replaceable while connections run, and the host names learned from DNS.

const Engine = @This();

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const core = @import("core");
const Config = core.Config;
const Monitor = @import("Monitor.zig");

gpa: Allocator,
io: Io,
mutex: Io.Mutex = .init,
current: *Snapshot,
names: Names,
queries: core.dns.Queries(1024) = .{},
/// Recent flows and totals, for the control interface.
monitor: Monitor = .{},
/// Bumped by every committed reload.
generation: u64 = 1,

pub const Names = core.dns.NameCache(4096);

/// A configuration plus the number of connections still using it. The last
/// user of a replaced configuration frees it, so a reload never waits for
/// connections and never pulls a proxy out from under one.
pub const Snapshot = struct {
    config: Config,
    refs: std.atomic.Value(u32),
    /// Flows decided by each rule, then by no rule, under this
    /// configuration.
    hits: []std.atomic.Value(u64),
    generation: u64 = 0,

    fn init(gpa: Allocator, config: Config) Allocator.Error!*Snapshot {
        const snap = try gpa.create(Snapshot);
        errdefer gpa.destroy(snap);
        const hits = try gpa.alloc(std.atomic.Value(u64), config.rules.len + 1);
        @memset(hits, .init(0));
        snap.* = .{ .config = config, .refs = .init(1), .hits = hits };
        return snap;
    }

    /// Counts a flow decided by rule `rule`, or by none.
    pub fn count(s: *Snapshot, rule: ?usize) void {
        const i = rule orelse s.hits.len - 1;
        _ = s.hits[@min(i, s.hits.len - 1)].fetchAdd(1, .monotonic);
    }
};

pub fn create(gpa: Allocator, io: Io, config: Config) Allocator.Error!*Engine {
    const e = try gpa.create(Engine);
    errdefer gpa.destroy(e);
    const snap = try Snapshot.init(gpa, config);
    errdefer e.free(snap);
    snap.generation = 1;
    e.* = .{ .gpa = gpa, .io = io, .current = snap, .names = try .init(gpa) };
    return e;
}

/// Callers must have released every snapshot they acquired.
pub fn destroy(e: *Engine) void {
    e.release(e.current);
    e.names.deinit(e.gpa);
    e.gpa.destroy(e);
}

pub fn acquire(e: *Engine) *Snapshot {
    e.mutex.lockUncancelable(e.io);
    defer e.mutex.unlock(e.io);
    _ = e.current.refs.fetchAdd(1, .monotonic);
    return e.current;
}

pub fn release(e: *Engine, snap: *Snapshot) void {
    if (snap.refs.fetchSub(1, .acq_rel) != 1) return;
    e.free(snap);
}

fn free(e: *Engine, snap: *Snapshot) void {
    snap.config.deinit();
    e.gpa.free(snap.hits);
    e.gpa.destroy(snap);
}

/// Takes ownership of `config` on success; connections already routed
/// keep the old one.
pub fn reload(e: *Engine, config: Config) Allocator.Error!void {
    e.commit(try e.stage(config));
}

/// The fallible half of a reload, so a caller can make other changes
/// between the two and back out with `discard`. Takes ownership of
/// `config` on success.
pub fn stage(e: *Engine, config: Config) Allocator.Error!*Snapshot {
    return Snapshot.init(e.gpa, config);
}

/// Makes a staged configuration current. Cannot fail.
pub fn commit(e: *Engine, snap: *Snapshot) void {
    e.mutex.lockUncancelable(e.io);
    const old = e.current;
    e.generation += 1;
    snap.generation = e.generation;
    e.current = snap;
    e.mutex.unlock(e.io);
    e.release(old);
}

/// Drops a staged configuration that was never committed.
pub fn discard(e: *Engine, snap: *Snapshot) void {
    e.release(snap);
}

/// Learns from a DNS response that came by a trusted way (through the
/// relay, from the destination it asked).
pub fn observeDns(e: *Engine, msg: []const u8) void {
    _ = e.names.learn(e.io, msg);
}

/// Feeds a UDP packet to or from port 53 seen on the wire: a query is
/// noted, and an answer learned from only if it answers one.
pub fn sniffed(e: *Engine, packet: []const u8) void {
    const d = core.ip.Datagram.of(packet) orelse return;
    if (d.dst.port == 53)
        e.queries.sent(e.io, d)
    else if (d.src.port == 53 and e.queries.answers(e.io, d))
        e.observeDns(d.payload);
}

const testing = std.testing;

test "a reload leaves running connections on their snapshot" {
    var diag: Config.Diagnostic = .{};
    const e = try create(testing.allocator, testing.io, try .parse(testing.allocator, "{\"relay\":{\"tcp_port\":1}}", &diag));
    defer e.destroy();

    const held = e.acquire();
    try e.reload(try .parse(testing.allocator, "{\"relay\":{\"tcp_port\":2}}", &diag));
    try testing.expectEqual(@as(u16, 1), held.config.relay.tcp_port);
    const fresh = e.acquire();
    try testing.expectEqual(@as(u16, 2), fresh.config.relay.tcp_port);
    e.release(fresh);
    e.release(held); // frees the first configuration (the leak checker verifies)
}

test "a sniffed answer teaches a name only if its query was seen" {
    var diag: Config.Diagnostic = .{};
    const e = try create(testing.allocator, testing.io, try .parse(testing.allocator, "{}", &diag));
    defer e.destroy();
    const ip = core.ip;
    const client: ip.Endpoint = .{ .addr = ip.mapped_prefix ++ [_]u8{ 10, 0, 0, 2 }, .port = 40000 };
    const server: ip.Endpoint = .{ .addr = ip.mapped_prefix ++ [_]u8{ 1, 1, 1, 1 }, .port = 53 };
    const question = [_]u8{ 0, 1, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1 };
    const answer = [_]u8{ 0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 1, 'a', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1 } ++
        [_]u8{ 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 9 };
    var buf: [128]u8 = undefined;
    var name: core.dns.Name = .{};
    const addr = core.pattern.ipFromV4(.{ 192, 0, 2, 9 });

    e.sniffed(ip.udp(&buf, server, client, &answer).?.bytes);
    try testing.expectEqual(null, e.names.get(e.io, addr, &name));
    e.sniffed(ip.udp(&buf, client, server, &question).?.bytes);
    e.sniffed(ip.udp(&buf, server, client, &answer).?.bytes);
    try testing.expectEqualStrings("a.test", e.names.get(e.io, addr, &name).?.name);
}
