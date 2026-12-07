//! Learning which host name an application resolved to an address, from the
//! plain DNS answers it receives. Rules can then match `*.example.com`, and a
//! proxy can be given the name instead of the address. An answer seen on the
//! wire counts only if it answers a query seen leaving (`Queries`).

const std = @import("std");
const Io = std.Io;
const pattern = @import("pattern.zig");
const Ip = pattern.Ip;
const Datagram = @import("ip.zig").Datagram;
const Endpoint = @import("ip.zig").Endpoint;

pub const max_name_len = 253;

pub const Name = struct {
    buf: [max_name_len]u8 = undefined,
    len: u8 = 0,

    pub fn slice(n: *const Name) []const u8 {
        return n.buf[0..n.len];
    }
};

pub const Record = struct { ip: Ip, ttl: u32 };

pub const ParseError = error{ NotAResponse, Malformed };

/// A DNS response: the name that was asked for, and an iterator over the
/// A and AAAA records that answer it: of class IN, for that name or for an
/// alias a CNAME before them led to, and lasting no longer than the
/// CNAMEs that led there. Other records in the answer section (anything a
/// server cared to add) are not the question's.
pub const Response = struct {
    msg: []const u8,
    question: Name,
    /// Offset of the next unread answer record.
    pos: usize,
    remaining: u16,
    /// The question's name and the aliases followed so far, by hash, each
    /// with the shortest TTL on the way to it.
    names: [max_names]u64 = undefined,
    reach: [max_names]u32 = undefined,
    names_len: u8 = 1,

    /// The question's name and up to seven aliases.
    const max_names = 8;

    pub fn parse(msg: []const u8) ParseError!Response {
        if (msg.len < 12) return error.Malformed;
        const flags = read16(msg, 2);
        const is_response = flags & 0x8000 != 0;
        const rcode = flags & 0x000f;
        if (!is_response or rcode != 0) return error.NotAResponse;
        const qdcount = read16(msg, 4);
        if (qdcount == 0) return error.NotAResponse;

        var r: Response = .{ .msg = msg, .question = .{}, .pos = 12, .remaining = read16(msg, 6) };
        r.pos = try readName(msg, r.pos, &r.question);
        r.names[0] = hashName(r.question.slice());
        r.reach[0] = std.math.maxInt(u32);
        r.pos += 4; // QTYPE, QCLASS
        for (1..qdcount) |_| r.pos = try skipName(msg, r.pos) + 4;
        if (r.pos > msg.len) return error.Malformed;
        return r;
    }

    /// The next address record that answers the question, following
    /// CNAMEs and skipping anything else.
    pub fn next(r: *Response) ParseError!?Record {
        while (r.remaining > 0) {
            r.remaining -= 1;
            var owner: Name = .{};
            const at = try readName(r.msg, r.pos, &owner);
            if (at + 10 > r.msg.len) return error.Malformed;
            const rtype = read16(r.msg, at);
            const class = read16(r.msg, at + 2);
            const ttl = std.mem.readInt(u32, r.msg[at + 4 ..][0..4], .big);
            const rdlen = read16(r.msg, at + 8);
            const data_at = at + 10;
            if (data_at + rdlen > r.msg.len) return error.Malformed;
            r.pos = data_at + rdlen;
            if (class != class_in) continue;
            const via = r.reach[r.indexOf(owner.slice()) orelse continue];
            const data = r.msg[data_at..r.pos];
            switch (rtype) {
                type_a => if (data.len == 4) return .{ .ip = pattern.ipFromV4(data[0..4].*), .ttl = @min(ttl, via) },
                type_aaaa => if (data.len == 16) return .{ .ip = pattern.ipFromV6(data[0..16].*), .ttl = @min(ttl, via) },
                type_cname => {
                    var alias: Name = .{};
                    // The alias may point anywhere, but must fill the record.
                    if (try readName(r.msg, data_at, &alias) != r.pos) return error.Malformed;
                    if (r.names_len == max_names) continue;
                    r.names[r.names_len] = hashName(alias.slice());
                    r.reach[r.names_len] = @min(ttl, via);
                    r.names_len += 1;
                },
                else => {},
            }
        }
        return null;
    }

    fn indexOf(r: *const Response, owner: []const u8) ?usize {
        return std.mem.indexOfScalar(u64, r.names[0..r.names_len], hashName(owner));
    }

    fn hashName(name: []const u8) u64 {
        return std.hash.Wyhash.hash(0, name);
    }

    const class_in = 1;
    const type_a = 1;
    const type_cname = 5;
    const type_aaaa = 28;
};

fn read16(msg: []const u8, at: usize) u16 {
    return std.mem.readInt(u16, msg[at..][0..2], .big);
}

/// Decodes a (possibly compressed) name at `at` into `out`, lower-cased and
/// dot-separated. Returns the offset just past the name in the message.
fn readName(msg: []const u8, start: usize, out: *Name) ParseError!usize {
    var at = start;
    var end: ?usize = null; // where the name ends in place, once a pointer is followed
    var jumps: u8 = 0;
    out.len = 0;
    while (true) {
        if (at >= msg.len) return error.Malformed;
        const len = msg[at];
        switch (len >> 6) {
            0 => {
                if (len == 0) return end orelse at + 1;
                const label = if (at + 1 + len <= msg.len) msg[at + 1 ..][0..len] else return error.Malformed;
                const sep: usize = @intFromBool(out.len > 0);
                if (out.len + sep + len > max_name_len) return error.Malformed;
                if (sep == 1) out.buf[out.len] = '.';
                _ = std.ascii.lowerString(out.buf[out.len + sep ..][0..len], label);
                out.len += @intCast(sep + len);
                at += 1 + len;
            },
            3 => {
                if (at + 1 >= msg.len) return error.Malformed;
                jumps += 1;
                if (jumps > 64) return error.Malformed; // pointer loop
                end = end orelse at + 2;
                at = @as(usize, len & 0x3f) << 8 | msg[at + 1];
            },
            else => return error.Malformed,
        }
    }
}

fn skipName(msg: []const u8, at: usize) ParseError!usize {
    var scratch: Name = .{};
    return readName(msg, at, &scratch);
}

/// Queries seen on their way out, so that only an answer to one of them is
/// learned from. Anyone can send a datagram from port 53; only someone who
/// saw the query knows its id, its question and the port it came from. Each
/// query is remembered as a hash in one of `capacity` slots for `wait_ms`
/// and answered once; a query that loses its slot, or an answer that
/// matches nothing, is simply not learned from. Lookups are never touched.
pub fn Queries(comptime capacity: u16) type {
    return struct {
        const Self = @This();

        pub const wait_ms = 10_000;

        mutex: Io.Mutex = .init,
        slots: [capacity]Slot = @splat(.{}),

        const Slot = struct { tag: u64 = 0, until_ms: i64 = 0 };

        /// Notes `d`, a query on its way to a server.
        pub fn sent(q: *Self, io: Io, d: Datagram) void {
            const t = tag(d.payload, false, d.src, d.dst) orelse return;
            q.mutex.lockUncancelable(io);
            defer q.mutex.unlock(io);
            q.slots[t % capacity] = .{ .tag = t, .until_ms = now(io) + wait_ms };
        }

        /// Whether `d`, from a server, answers a query noted and not yet
        /// answered; if so, the query is answered.
        pub fn answers(q: *Self, io: Io, d: Datagram) bool {
            const t = tag(d.payload, true, d.dst, d.src) orelse return false;
            q.mutex.lockUncancelable(io);
            defer q.mutex.unlock(io);
            const slot = &q.slots[t % capacity];
            if (slot.tag != t or slot.until_ms <= now(io)) return false;
            slot.* = .{};
            return true;
        }

        /// What a query and its answer have in common: endpoints, id and
        /// question, as sent. Null if `msg` is not a DNS message of that kind.
        fn tag(msg: []const u8, response: bool, client: Endpoint, server: Endpoint) ?u64 {
            if (msg.len < 12 or (msg[2] & 0x80 != 0) != response) return null;
            var end: usize = 12;
            for (0..read16(msg, 4)) |_| end = (skipName(msg, end) catch return null) + 4;
            if (end == 12 or end > msg.len) return null;
            var h: std.hash.Wyhash = .init(0);
            std.hash.autoHash(&h, client);
            std.hash.autoHash(&h, server);
            h.update(msg[0..2]);
            h.update(msg[12..end]);
            return h.final() | 1; // never the empty slot's 0
        }

        fn now(io: Io) i64 {
            return Io.Clock.awake.now(io).toMilliseconds();
        }
    };
}

/// Remembers which name each address was looked up by. Within the answer's
/// TTL the name is `fresh`: it may stand in for the address, as the target
/// given to a proxy. Applications cache answers longer than their TTL
/// (browsers about a minute), so for at least `grace_s` the name is still
/// kept, but only as a hint for matching rules; the address stays the
/// destination. An address that answers for two different names while both
/// are kept (a CDN, a shared host) is ambiguous and has no name until all
/// but one have expired, so a rule is never applied to the wrong site. Holds the newest
/// `capacity` addresses; when full, the oldest goes. All memory is reserved
/// up front, so learning a name never allocates.
pub fn NameCache(comptime capacity: u16) type {
    return struct {
        const Self = @This();

        pub const grace_s = 60;

        pub const Hint = struct {
            name: []const u8,
            /// Within the answer's TTL.
            fresh: bool,
        };

        mutex: Io.Mutex = .init,
        index: std.AutoArrayHashMapUnmanaged(Ip, u16) = .empty,
        slots: [capacity]Entry = undefined,
        used: u16 = 0,
        oldest: u16 = 0,

        const Entry = struct {
            ip: Ip,
            name: Name,
            /// On the awake clock, in seconds: the end of the TTL, and of
            /// the time the name is kept at all.
            fresh_until_s: i64,
            kept_until_s: i64,
            /// Another name the address answered for, by hash, and until
            /// when the last such name is kept: while it is, the address
            /// has no name.
            rival: u64,
            rival_until_s: i64,
        };

        pub fn init(gpa: std.mem.Allocator) !Self {
            var self: Self = .{};
            try self.index.ensureTotalCapacity(gpa, capacity);
            return self;
        }

        pub fn deinit(self: *Self, gpa: std.mem.Allocator) void {
            self.index.deinit(gpa);
        }

        pub fn put(self: *Self, io: Io, ip: Ip, name: []const u8, ttl_s: u32) void {
            self.putAt(io, ip, name, ttl_s, now(io));
        }

        /// Copies the name for `ip` into `out` (the cache may change after
        /// the lock is released). Null when unknown, expired or ambiguous.
        pub fn get(self: *Self, io: Io, ip: Ip, out: *Name) ?Hint {
            return self.getAt(io, ip, out, now(io));
        }

        /// Records every address in a DNS response under the name that was asked for.
        pub fn learn(self: *Self, io: Io, msg: []const u8) usize {
            var r = Response.parse(msg) catch return 0;
            const at = now(io);
            var n: usize = 0;
            while (r.next() catch return n) |rec| : (n += 1) self.putAt(io, rec.ip, r.question.slice(), rec.ttl, at);
            return n;
        }

        /// `put` at a given time, on the clock `now` reads.
        pub fn putAt(self: *Self, io: Io, ip: Ip, name: []const u8, ttl_s: u32, now_s: i64) void {
            if (name.len > max_name_len) return;
            const fresh_until_s = now_s + ttl_s;
            const kept_until_s = now_s + @max(ttl_s, grace_s);
            self.mutex.lockUncancelable(io);
            defer self.mutex.unlock(io);

            if (self.index.get(ip)) |slot| {
                const e = &self.slots[slot];
                const h = std.hash.Wyhash.hash(0, name);
                const rival_kept = e.rival_until_s > now_s;
                if (e.kept_until_s <= now_s) {
                    // Its name is gone; a rival that is still kept stays one.
                    const old = e.*;
                    e.* = entry(ip, name, fresh_until_s, kept_until_s);
                    if (rival_kept and old.rival != h) {
                        e.rival = old.rival;
                        e.rival_until_s = old.rival_until_s;
                    }
                } else if (std.mem.eql(u8, e.name.slice(), name)) {
                    e.fresh_until_s = @max(e.fresh_until_s, fresh_until_s);
                    e.kept_until_s = @max(e.kept_until_s, kept_until_s);
                } else {
                    e.rival = h;
                    e.rival_until_s = if (rival_kept) @max(e.rival_until_s, kept_until_s) else kept_until_s;
                }
                return;
            }
            const slot = if (self.used < capacity) s: {
                self.used += 1;
                break :s self.used - 1;
            } else s: {
                const s = self.oldest;
                self.oldest = (s + 1) % capacity;
                _ = self.index.swapRemove(self.slots[s].ip);
                break :s s;
            };
            self.index.putAssumeCapacity(ip, slot);
            self.slots[slot] = entry(ip, name, fresh_until_s, kept_until_s);
        }

        /// `get` at a given time, on the clock `now` reads.
        pub fn getAt(self: *Self, io: Io, ip: Ip, out: *Name, now_s: i64) ?Hint {
            self.mutex.lockUncancelable(io);
            defer self.mutex.unlock(io);
            const e = &self.slots[self.index.get(ip) orelse return null];
            if (e.kept_until_s <= now_s or e.rival_until_s > now_s) return null;
            out.* = e.name;
            return .{ .name = out.slice(), .fresh = e.fresh_until_s > now_s };
        }

        fn entry(ip: Ip, name: []const u8, fresh_until_s: i64, kept_until_s: i64) Entry {
            var e: Entry = .{
                .ip = ip,
                .name = .{ .len = @intCast(name.len) },
                .fresh_until_s = fresh_until_s,
                .kept_until_s = kept_until_s,
                .rival = 0,
                .rival_until_s = 0,
            };
            @memcpy(e.name.buf[0..name.len], name);
            return e;
        }

        pub fn now(io: Io) i64 {
            return Io.Clock.awake.now(io).toSeconds();
        }
    };
}

// ------------------------------------------------------------------ tests ---

const testing = std.testing;

/// www.Example.com -> CNAME edge.example.net -> A 93.184.216.34, AAAA 2606:2800::1
const sample_response = [_]u8{
    0x12, 0x34, 0x81, 0x80, 0, 1, 0, 3, 0, 0, 0, 0, // header: response, 1 question, 3 answers
    3, 'w', 'w', 'w', 7, 'E', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1, // question
    0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 18, // CNAME, rdata:
    4, 'e', 'd', 'g', 'e', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'n', 'e', 't', 0, // offset 45
    0xc0, 45, 0, 1, 0, 1, 0, 0, 1, 0, 0, 4, 93, 184, 216, 34, // A
    0xc0, 45, 0, 28, 0, 1, 0, 0, 1, 0, 0, 16, 0x26, 0x06, 0x28, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, // AAAA
};

test "answers are attributed to the question name" {
    var r = try Response.parse(&sample_response);
    try testing.expectEqualStrings("www.example.com", r.question.slice());
    const a = (try r.next()).?;
    try testing.expectEqual(pattern.parseIp("93.184.216.34").?, a.ip);
    try testing.expectEqual(@as(u32, 60), a.ttl); // the A says 256, but the CNAME only 60
    try testing.expectEqual(pattern.parseIp("2606:2800::1").?, (try r.next()).?.ip);
    try testing.expectEqual(@as(?Record, null), try r.next());
}

test "queries, errors and malformed messages are rejected" {
    var query = sample_response;
    query[2] = 0x01; // QR bit clear
    try testing.expectError(error.NotAResponse, Response.parse(&query));
    var nxdomain = sample_response;
    nxdomain[3] = 0x83;
    try testing.expectError(error.NotAResponse, Response.parse(&nxdomain));
    try testing.expectError(error.Malformed, Response.parse(sample_response[0..20]));
    var looped = sample_response;
    looped[12] = 0xc0; // question name points at itself
    looped[13] = 12;
    try testing.expectError(error.Malformed, Response.parse(&looped));
}

test "fuzz: parsing arbitrary bytes never crashes" {
    try testing.fuzz({}, struct {
        fn run(_: void, smith: *testing.Smith) !void {
            var buf: [512]u8 = undefined;
            const msg = buf[0..smith.value(u9)];
            smith.bytes(msg);
            var r = Response.parse(msg) catch return;
            while (r.next() catch return) |_| {}
        }
    }.run, .{ .corpus = &.{&sample_response} });
}

fn expectHint(expect: ?[]const u8, fresh: bool, got: anytype) !void {
    if (expect) |name| {
        try testing.expectEqualStrings(name, got.?.name);
        try testing.expectEqual(fresh, got.?.fresh);
    } else try testing.expectEqual(null, got);
}

test "cache learns, expires and evicts" {
    const io = testing.io;
    var cache: NameCache(2) = try .init(testing.allocator);
    defer cache.deinit(testing.allocator);
    var name: Name = .{};
    const example = pattern.parseIp("93.184.216.34").?;

    try testing.expectEqual(@as(usize, 2), cache.learn(io, &sample_response));
    try expectHint("www.example.com", true, cache.get(io, example, &name));

    const t = 1000;
    cache.putAt(io, 1, "one.test", 0, t);
    try expectHint(null, false, cache.get(io, example, &name)); // oldest went first
    // A TTL of 0 is never fresh, but the name is kept as a hint for a minute.
    try expectHint("one.test", false, cache.getAt(io, 1, &name, t));
    try expectHint("one.test", false, cache.getAt(io, 1, &name, t + 59));
    try expectHint(null, false, cache.getAt(io, 1, &name, t + 60));
    cache.putAt(io, 1, "uno.test", 300, t + 60); // expired, so simply replaced
    try expectHint("uno.test", true, cache.getAt(io, 1, &name, t + 359));
    try expectHint(null, false, cache.getAt(io, 1, &name, t + 360));
}

test "an address shared by two kept names has no name while both are kept" {
    const io = testing.io;
    var cache: NameCache(4) = try .init(testing.allocator);
    defer cache.deinit(testing.allocator);
    var name: Name = .{};
    const t = 1000;

    cache.putAt(io, 7, "a.test", 100, t);
    cache.putAt(io, 7, "a.test", 100, t + 50); // the same name only refreshes
    try expectHint("a.test", true, cache.getAt(io, 7, &name, t + 149));
    // b.test arrives while a.test is only a hint: still ambiguous.
    cache.putAt(io, 7, "a.test", 5, t + 200);
    cache.putAt(io, 7, "b.test", 300, t + 230);
    try expectHint(null, false, cache.getAt(io, 7, &name, t + 231));
    try expectHint(null, false, cache.getAt(io, 7, &name, t + 529));
    cache.putAt(io, 7, "b.test", 300, t + 530);
    try expectHint("b.test", true, cache.getAt(io, 7, &name, t + 531));
}

test "a name looked up again and again gets its address back once the other name expires" {
    const io = testing.io;
    var cache: NameCache(4) = try .init(testing.allocator);
    defer cache.deinit(testing.allocator);
    var name: Name = .{};
    const t = 1000;

    // b.test once, then a.test every 30 s, and the other way round.
    for ([_][2][]const u8{ .{ "a.test", "b.test" }, .{ "b.test", "a.test" } }, 0..) |order, ip| {
        cache.putAt(io, ip, order[0], 60, t);
        cache.putAt(io, ip, order[1], 60, t + 10);
        cache.putAt(io, ip, "a.test", 60, t + 30);
        try expectHint(null, false, cache.getAt(io, ip, &name, t + 31));
        var at: i64 = t + 60;
        while (at < t + 300) : (at += 30) cache.putAt(io, ip, "a.test", 60, at);
        try expectHint("a.test", true, cache.getAt(io, ip, &name, at));
    }
}

test "only an answer to a query seen leaving is believed, and only once" {
    const ip = @import("ip.zig");
    const Q = Queries(64);
    var q: Q = .{};
    const io = testing.io;
    const client: ip.Endpoint = .{ .addr = ip.mapped_prefix ++ [_]u8{ 10, 0, 0, 2 }, .port = 40000 };
    const server: ip.Endpoint = .{ .addr = ip.mapped_prefix ++ [_]u8{ 1, 1, 1, 1 }, .port = 53 };
    var query = sample_response;
    query[2] = 0x01; // the same message as a query
    const answer: Datagram = .{ .src = server, .dst = client, .payload = &sample_response };

    try testing.expect(!q.answers(io, answer)); // unasked
    q.sent(io, .{ .src = client, .dst = server, .payload = query[0..33] });
    var other_id = sample_response;
    other_id[1] +%= 1;
    try testing.expect(!q.answers(io, .{ .src = server, .dst = client, .payload = &other_id }));
    var other_port = answer;
    other_port.dst.port += 1;
    try testing.expect(!q.answers(io, other_port));
    var other_server = answer;
    other_server.src.addr[15] = 2;
    try testing.expect(!q.answers(io, other_server));
    try testing.expect(q.answers(io, answer));
    try testing.expect(!q.answers(io, answer)); // already answered
}

test "only records for the question or its aliases, of class IN, answer it" {
    // a.test -> CNAME b.test -> A 192.0.2.1, among an A for d.test before
    // it, a CHAOS-class A for a.test, and an A for c.test after it.
    const msg = [_]u8{
        0, 1, 0x81, 0x80, 0, 1, 0, 5, 0, 0, 0, 0, // 1 question, 5 answers
        1, 'a', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1, // a.test A IN (offset 12)
        1, 'd', 0xc0, 14, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 4, // d.test A: not asked for
        0xc0, 12, 0, 1, 0, 3, 0, 0, 0, 60, 0, 4, 198, 51, 100, 3, // a.test A, class CHAOS
        0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 30, 0, 4, 1, 'b', 0xc0, 14, // a.test CNAME b.test (b.test at 70), TTL 30
        0xc0, 70, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1, // b.test A: the answer
        1, 'c', 0xc0, 14, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 9, // c.test A: not asked for
    };
    var r = try Response.parse(&msg);
    const got = (try r.next()).?;
    try testing.expectEqual(pattern.parseIp("192.0.2.1").?, got.ip);
    try testing.expectEqual(30, got.ttl); // no longer than the CNAME
    try testing.expectEqual(@as(?Record, null), try r.next());

    // A CNAME whose name ends short of its record's end is malformed.
    var short = msg;
    short[69] = 5; // RDLENGTH 5: one byte past the name
    r = try Response.parse(short[0..]);
    try testing.expectError(error.Malformed, r.next());
}
