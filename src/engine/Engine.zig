//! State shared by every relayed connection: the routing configuration,
//! replaceable while connections run, and the host names learned from DNS.

const Engine = @This();

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const core = @import("core");
const Config = core.Config;

gpa: Allocator,
io: Io,
mutex: Io.Mutex = .init,
current: *Snapshot,
names: Names,

pub const Names = core.dns.NameCache(4096);

/// A configuration plus the number of connections still using it. The last
/// user of a replaced configuration frees it, so a reload never waits for
/// connections and never pulls a proxy out from under one.
pub const Snapshot = struct {
    config: Config,
    refs: std.atomic.Value(u32),
};

pub fn create(gpa: Allocator, io: Io, config: Config) Allocator.Error!*Engine {
    const e = try gpa.create(Engine);
    errdefer gpa.destroy(e);
    const snap = try gpa.create(Snapshot);
    errdefer gpa.destroy(snap);
    snap.* = .{ .config = config, .refs = .init(1) };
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
    snap.config.deinit();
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
    const snap = try e.gpa.create(Snapshot);
    snap.* = .{ .config = config, .refs = .init(1) };
    return snap;
}

/// Makes a staged configuration current. Cannot fail.
pub fn commit(e: *Engine, snap: *Snapshot) void {
    e.mutex.lockUncancelable(e.io);
    const old = e.current;
    e.current = snap;
    e.mutex.unlock(e.io);
    e.release(old);
}

/// Drops a staged configuration that was never committed.
pub fn discard(e: *Engine, snap: *Snapshot) void {
    e.release(snap);
}

/// Feeds a DNS response observed on its way to an application.
pub fn observeDns(e: *Engine, msg: []const u8) void {
    _ = e.names.learn(e.io, msg);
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
