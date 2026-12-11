//! Where the time goes in setting up a connection, for diagnosing: for a
//! few stages, how many times each ran, their total and longest time, and
//! how the times spread over powers of two of a microsecond. Also how many
//! connections the relay carries at once. Kept for the whole process and
//! cheap enough to leave on: a clock read and a few atomic adds per stage.
//! The control interface serves it as JSON.

const std = @import("std");
const Io = std.Io;

pub const Stage = enum {
    /// From the relay accepting a connection until its task starts.
    relay_start,
    /// Asking the platform where the connection was going.
    relay_lookup,
    /// Connecting onward, directly or through the proxies, against the
    /// handshake timer: starting and tearing down the timer included.
    relay_dial,
    /// Connecting onward alone, without the timer around it.
    dial_connect,
    /// Waiting for the Windows interceptor's lock in the packet loop.
    divert_lock,
    /// Deciding about a packet that opens a connection (Windows), finding
    /// its owner included.
    divert_syn,
    /// Deciding about any other TCP packet (Windows).
    divert_other,
    /// Reading the system's TCP table to find who opened a connection
    /// (Windows).
    owner_table,
    /// Reading that process's executable path (Windows).
    owner_exe,
    /// Finding who opened a connection among those whose `connect()` the
    /// socket layer reported (Windows).
    owner_event,
    /// The same, when the report came only after the SYN: the wait
    /// included (Windows).
    owner_wait,
};

/// Things that happen to connections on the way, only counted.
pub const Event = enum {
    /// A SYN for a connection already open, taken as a retransmission
    /// (Windows).
    syn_again,
    /// A packet from the relay for no connection it knows (Windows).
    relay_untracked,
    /// A reset from the application's side (Windows).
    rst_app,
    /// A reset from the relay's side (Windows).
    rst_relay,
};

/// Bucket 0 holds times under 1 µs, bucket k times from 2^(k-1) µs up to
/// 2^k µs, the last everything longer.
pub const buckets = 25;

const Counter = struct {
    count: std.atomic.Value(u64) = .init(0),
    sum_ns: std.atomic.Value(u64) = .init(0),
    max_ns: std.atomic.Value(u64) = .init(0),
    histogram: [buckets]std.atomic.Value(u64) = @splat(.init(0)),
};

const stage_count = std.enums.values(Stage).len;
var counters: [stage_count]Counter = @splat(.{});
var events: [std.enums.values(Event).len]std.atomic.Value(u64) = @splat(.init(0));

/// Connections the relay is serving now, and the most at once.
var active: std.atomic.Value(u64) = .init(0);
var peak: std.atomic.Value(u64) = .init(0);
/// Connections the relay accepted and dropped for want of concurrency.
var dropped: std.atomic.Value(u64) = .init(0);

pub fn now(io: Io) u64 {
    return @intCast(Io.Clock.awake.now(io).toNanoseconds());
}

/// Records that `stage` took from `start` (a `now`) until now.
pub fn since(io: Io, stage: Stage, start: u64) void {
    record(stage, now(io) -| start);
}

pub fn record(stage: Stage, ns: u64) void {
    const c = &counters[@backingInt(stage)];
    _ = c.count.fetchAdd(1, .monotonic);
    _ = c.sum_ns.fetchAdd(ns, .monotonic);
    _ = c.max_ns.fetchMax(ns, .monotonic);
    _ = c.histogram[bucket(ns)].fetchAdd(1, .monotonic);
}

fn bucket(ns: u64) usize {
    const us = ns / std.time.ns_per_us;
    if (us == 0) return 0;
    return @min(buckets - 1, @as(usize, std.math.log2_int(u64, us)) + 1);
}

pub fn count(event: Event) void {
    _ = events[@backingInt(event)].fetchAdd(1, .monotonic);
}

pub fn opened() void {
    const n = active.fetchAdd(1, .monotonic) + 1;
    _ = peak.fetchMax(n, .monotonic);
}

pub fn closed() void {
    _ = active.fetchSub(1, .monotonic);
}

pub fn drop() void {
    _ = dropped.fetchAdd(1, .monotonic);
}

/// Starts every count again; the connections open now stay counted.
pub fn reset() void {
    for (&counters) |*c| {
        c.count.store(0, .monotonic);
        c.sum_ns.store(0, .monotonic);
        c.max_ns.store(0, .monotonic);
        for (&c.histogram) |*h| h.store(0, .monotonic);
    }
    for (&events) |*e| e.store(0, .monotonic);
    peak.store(active.load(.monotonic), .monotonic);
    dropped.store(0, .monotonic);
}

/// {"active":…,"peak":…,"dropped":…,"stages":[{"name":…,"count":…,
/// "sum_ns":…,"max_ns":…,"histogram":[…]},…],"events":{"syn_again":…,…}}
pub fn writeJson(w: *Io.Writer) Io.Writer.Error!void {
    try w.print("{{\"active\":{d},\"peak\":{d},\"dropped\":{d},\"stages\":[", .{ active.load(.monotonic), peak.load(.monotonic), dropped.load(.monotonic) });
    for (&counters, 0..) |*c, i| {
        if (i > 0) try w.writeByte(',');
        try w.print("{{\"name\":\"{t}\",\"count\":{d},\"sum_ns\":{d},\"max_ns\":{d},\"histogram\":[", .{
            @as(Stage, @fromBackingInt(@intCast(i))),
            c.count.load(.monotonic),
            c.sum_ns.load(.monotonic),
            c.max_ns.load(.monotonic),
        });
        for (&c.histogram, 0..) |*h, k| {
            if (k > 0) try w.writeByte(',');
            try w.print("{d}", .{h.load(.monotonic)});
        }
        try w.writeAll("]}");
    }
    try w.writeAll("],\"events\":{");
    for (&events, 0..) |*e, i| {
        if (i > 0) try w.writeByte(',');
        try w.print("\"{t}\":{d}", .{ @as(Event, @fromBackingInt(@intCast(i))), e.load(.monotonic) });
    }
    try w.writeAll("}}");
}

test "bucket" {
    try std.testing.expectEqual(0, bucket(999));
    try std.testing.expectEqual(1, bucket(1_000));
    try std.testing.expectEqual(2, bucket(2_000));
    try std.testing.expectEqual(2, bucket(3_999));
    try std.testing.expectEqual(3, bucket(4_000));
    try std.testing.expectEqual(buckets - 1, bucket(std.math.maxInt(u64)));
}

test "writeJson" {
    reset();
    record(.relay_dial, 1_500);
    count(.syn_again);
    var buf: [4096]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    try writeJson(&w);
    const text = w.buffered();
    try std.testing.expect(std.mem.indexOf(u8, text, "{\"name\":\"relay_dial\",\"count\":1,\"sum_ns\":1500,\"max_ns\":1500,\"histogram\":[0,1,0") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"events\":{\"syn_again\":1,\"relay_untracked\":0") != null);
    try std.testing.expect(std.mem.endsWith(u8, text, "}}"));
}
