//! What the relay has been doing, for people watching: the most recent
//! connections and UDP flows with where each went, and running totals.
//! Bounded: once full, a new flow takes the slot of the one that ended
//! longest ago (or, if none has ended, the oldest), so watching never
//! costs more than a fixed amount of memory.

const Monitor = @This();

const std = @import("std");
const Io = std.Io;
const core = @import("core");
const stream = @import("stream.zig");

const pattern = core.pattern;
const Config = core.Config;

pub const capacity = 512;

mutex: Io.Mutex = .init,
entries: [capacity]Entry = @splat(.{}),
next_id: u64 = 1,
totals: Totals = .{},

pub const Verdict = enum { proxy, direct, block };

/// Flows decided, by verdict, and bytes carried by flows that have ended.
pub const Totals = struct {
    proxy: u64 = 0,
    direct: u64 = 0,
    block: u64 = 0,
    sent: u64 = 0,
    received: u64 = 0,
};

/// Short text kept inline, cut to fit.
pub fn Text(comptime n: usize) type {
    return struct {
        buf: [n]u8 = undefined,
        len: u8 = 0,

        const Self = @This();

        pub fn of(s: []const u8) Self {
            var t: Self = .{};
            // Cut on a UTF-8 boundary, so the text stays valid.
            var len = @min(s.len, n);
            while (len > 0 and len < s.len and (s[len] & 0xc0) == 0x80) len -= 1;
            @memcpy(t.buf[0..len], s[0..len]);
            t.len = @intCast(len);
            return t;
        }

        pub fn slice(t: *const Self) []const u8 {
            return t.buf[0..t.len];
        }
    };
}

pub const Entry = struct {
    /// 0: an empty slot.
    id: u64 = 0,
    /// Wall-clock milliseconds since the Unix epoch.
    start_ms: i64 = 0,
    /// 0 while open.
    end_ms: i64 = 0,
    udp: bool = false,
    pid: u32 = 0,
    dst: pattern.Ip = 0,
    port: u16 = 0,
    exe: Text(64) = .{},
    host: Text(128) = .{},
    /// The proxy's name (or "#id"); empty unless proxied.
    via: Text(48) = .{},
    /// Index of the deciding rule, or -1 when none matched.
    rule: i32 = -1,
    verdict: Verdict = .direct,
    /// The verdict is the UDP fallback for a proxy unable to carry UDP.
    fallback: bool = false,
    /// The far side could not be reached.
    failed: bool = false,
    sent: u64 = 0,
    received: u64 = 0,
    /// While open, the counters the relay updates.
    live: ?*const stream.Counters = null,
};

/// What the relay knows about a flow once it is decided.
pub const Info = struct {
    udp: bool,
    pid: u32 = 0,
    dst: pattern.Ip,
    port: u16,
    /// The executable's file name.
    exe: []const u8 = "",
    host: ?[]const u8 = null,
    decision: Config.Decision,
};

/// Identifies an open entry; stale once its slot has been taken.
pub const Handle = struct { slot: u32, id: u64 };

fn wallMs(io: Io) i64 {
    return Io.Clock.real.now(io).toMilliseconds();
}

fn fill(e: *Entry, id: u64, now: i64, info: Info) void {
    e.* = .{
        .id = id,
        .start_ms = now,
        .udp = info.udp,
        .pid = info.pid,
        .dst = info.dst,
        .port = info.port,
        .exe = .of(info.exe),
        .host = .of(info.host orelse ""),
        .rule = if (info.decision.rule) |r| @intCast(@min(r, std.math.maxInt(i32))) else -1,
        .fallback = info.decision.fallback,
        .verdict = switch (info.decision.verdict) {
            .direct => .direct,
            .block => .block,
            .proxy => .proxy,
        },
    };
    switch (info.decision.verdict) {
        .proxy => |p| {
            var buf: [48]u8 = undefined;
            e.via = .of(if (p.name.len > 0) p.name else std.fmt.bufPrint(&buf, "#{d}", .{p.id}) catch buf[0..0]);
        },
        else => {},
    }
}

/// With the mutex held: the slot a new entry goes in.
fn claim(m: *Monitor) u32 {
    var best: u32 = 0;
    var best_end: i64 = std.math.maxInt(i64);
    var oldest: u32 = 0;
    var oldest_start: i64 = std.math.maxInt(i64);
    for (&m.entries, 0..) |*e, i| {
        if (e.id == 0) return @intCast(i);
        if (e.end_ms != 0 and e.end_ms < best_end) {
            best_end = e.end_ms;
            best = @intCast(i);
        }
        if (e.start_ms < oldest_start) {
            oldest_start = e.start_ms;
            oldest = @intCast(i);
        }
    }
    if (best_end != std.math.maxInt(i64)) return best;
    // Every slot is open: the oldest is forgotten, though it still runs.
    const e = &m.entries[oldest];
    if (e.live) |c| m.account(c.sent.load(.monotonic), c.received.load(.monotonic));
    return oldest;
}

fn account(m: *Monitor, sent: u64, received: u64) void {
    m.totals.sent +%= sent;
    m.totals.received +%= received;
}

fn tally(m: *Monitor, v: Verdict) void {
    switch (v) {
        .proxy => m.totals.proxy += 1,
        .direct => m.totals.direct += 1,
        .block => m.totals.block += 1,
    }
}

/// Records a flow that is being carried, whose bytes `live` counts until
/// `close`. `live` must stay valid until then.
pub fn open(m: *Monitor, io: Io, info: Info, live: *const stream.Counters) Handle {
    const now = wallMs(io);
    m.mutex.lockUncancelable(io);
    defer m.mutex.unlock(io);
    const slot = m.claim();
    const id = m.next_id;
    m.next_id += 1;
    const e = &m.entries[slot];
    fill(e, id, now, info);
    e.live = live;
    m.tally(e.verdict);
    return .{ .slot = slot, .id = id };
}

/// Records the end of a flow `open` recorded, with its final byte counts;
/// `failed` if its far side was never reached.
pub fn close(m: *Monitor, io: Io, h: Handle, failed: bool) void {
    const now = wallMs(io);
    m.mutex.lockUncancelable(io);
    defer m.mutex.unlock(io);
    const e = &m.entries[h.slot];
    if (e.id != h.id) return; // its slot was taken; claim() accounted for it
    if (e.live) |c| {
        e.sent = c.sent.load(.monotonic);
        e.received = c.received.load(.monotonic);
        m.account(e.sent, e.received);
    }
    e.live = null;
    e.end_ms = @max(now, e.start_ms + 1);
    e.failed = failed;
}

/// Records a flow that ended as soon as it was decided: blocked, or not
/// carried because its far side could not be reached.
pub fn ended(m: *Monitor, io: Io, info: Info, failed: bool) void {
    const now = wallMs(io);
    m.mutex.lockUncancelable(io);
    defer m.mutex.unlock(io);
    const slot = m.claim();
    const e = &m.entries[slot];
    fill(e, m.next_id, now, info);
    m.next_id += 1;
    e.end_ms = now + 1;
    e.failed = failed;
    m.tally(e.verdict);
}

/// A consistent copy of what is recorded: the entries in use (with their
/// current byte counts) into `out`, newest first, and the totals including
/// bytes of open flows. Returns how many entries were copied.
pub fn read(m: *Monitor, io: Io, out: []Entry, totals: *Totals) usize {
    m.mutex.lockUncancelable(io);
    defer m.mutex.unlock(io);
    totals.* = m.totals;
    var n: usize = 0;
    for (&m.entries) |*e| {
        if (e.id == 0) continue;
        var copy = e.*;
        if (e.live) |c| {
            copy.sent = c.sent.load(.monotonic);
            copy.received = c.received.load(.monotonic);
            totals.sent +%= copy.sent;
            totals.received +%= copy.received;
        }
        copy.live = null;
        if (n < out.len) {
            out[n] = copy;
            n += 1;
        }
    }
    std.mem.sort(Entry, out[0..n], {}, newerFirst);
    return n;
}

fn newerFirst(_: void, a: Entry, b: Entry) bool {
    return a.id > b.id;
}

// ------------------------------------------------------------------ tests ---

const testing = std.testing;

fn sample(verdict: Config.Verdict, port: u16) Info {
    return .{ .udp = false, .dst = pattern.ipFromV4(.{ 192, 0, 2, 1 }), .port = port, .exe = "curl", .decision = .{ .verdict = verdict, .rule = 0 } };
}

test "flows are recorded with live byte counts, then their totals" {
    const m = try testing.allocator.create(Monitor);
    defer testing.allocator.destroy(m);
    m.* = .{};
    const io = testing.io;
    var c: stream.Counters = .{};
    const h = m.open(io, sample(.direct, 443), &c);
    _ = c.sent.fetchAdd(10, .monotonic);
    _ = c.received.fetchAdd(20, .monotonic);
    m.ended(io, sample(.block, 80), false);

    var out: [4]Entry = undefined;
    var totals: Totals = undefined;
    try testing.expectEqual(2, m.read(io, &out, &totals));
    try testing.expectEqual(Verdict.block, out[0].verdict);
    try testing.expect(out[0].end_ms != 0);
    try testing.expectEqual(0, out[1].end_ms);
    try testing.expectEqual(20, out[1].received);
    try testing.expectEqual(Totals{ .direct = 1, .block = 1, .sent = 10, .received = 20 }, totals);

    _ = c.received.fetchAdd(5, .monotonic);
    m.close(io, h, false);
    _ = c.received.fetchAdd(100, .monotonic); // after close: not counted
    _ = m.read(io, &out, &totals);
    try testing.expectEqual(25, out[1].received);
    try testing.expect(out[1].end_ms > 0);
    try testing.expectEqual(25, totals.received);
}

test "a full monitor reuses the slot that ended longest ago" {
    const m = try testing.allocator.create(Monitor);
    defer testing.allocator.destroy(m);
    m.* = .{};
    const io = testing.io;
    var c: stream.Counters = .{};
    const kept = m.open(io, sample(.direct, 1), &c);
    for (0..capacity - 1) |i| m.ended(io, sample(.block, @intCast(i + 2)), false);
    m.ended(io, sample(.block, 9999), false);

    const out = try testing.allocator.alloc(Entry, capacity);
    defer testing.allocator.free(out);
    var totals: Totals = undefined;
    try testing.expectEqual(capacity, m.read(io, out, &totals));
    try testing.expectEqual(9999, out[0].port);
    // The open flow survived; the first one that ended did not.
    var open_seen = false;
    for (out) |e| {
        if (e.end_ms == 0) open_seen = true;
        try testing.expect(e.port != 2);
    }
    try testing.expect(open_seen);
    m.close(io, kept, false);
    try testing.expectEqual(capacity + 1, totals.direct + totals.block);
}

test "a slot taken from an open flow keeps its bytes in the totals" {
    const m = try testing.allocator.create(Monitor);
    defer testing.allocator.destroy(m);
    m.* = .{};
    const io = testing.io;
    var counters: [capacity]stream.Counters = @splat(.{});
    var handles: [capacity]Handle = undefined;
    for (&counters, &handles) |*c, *h| {
        h.* = m.open(io, sample(.direct, 1), c);
        _ = c.sent.fetchAdd(1, .monotonic);
    }
    var extra: stream.Counters = .{};
    const late = m.open(io, sample(.direct, 2), &extra);
    m.close(io, handles[0], false); // stale: ignored
    var out: [1]Entry = undefined;
    var totals: Totals = undefined;
    _ = m.read(io, &out, &totals);
    try testing.expectEqual(capacity, totals.sent);
    m.close(io, late, false);
}

test "text is cut on a character boundary" {
    const t: Text(4) = .of("ab\u{4e2d}");
    try testing.expectEqualStrings("ab", t.slice());
    try testing.expectEqualStrings("abc", Text(4).of("abc").slice());
}
