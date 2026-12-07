//! Learning which host name an application resolved to an address, from the
//! plain DNS answers it receives. Rules can then match `*.example.com`, and a
//! proxy can be given the name instead of the address.

const std = @import("std");
const Io = std.Io;
const pattern = @import("pattern.zig");
const Ip = pattern.Ip;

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
/// A and AAAA records that answer it.
pub const Response = struct {
    msg: []const u8,
    question: Name,
    /// Offset of the next unread answer record.
    pos: usize,
    remaining: u16,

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
        r.pos += 4; // QTYPE, QCLASS
        for (1..qdcount) |_| r.pos = try skipName(msg, r.pos) + 4;
        if (r.pos > msg.len) return error.Malformed;
        return r;
    }

    /// The next address record, skipping CNAMEs and anything else.
    pub fn next(r: *Response) ParseError!?Record {
        while (r.remaining > 0) {
            r.remaining -= 1;
            const at = try skipName(r.msg, r.pos);
            if (at + 10 > r.msg.len) return error.Malformed;
            const rtype = read16(r.msg, at);
            const ttl = std.mem.readInt(u32, r.msg[at + 4 ..][0..4], .big);
            const rdlen = read16(r.msg, at + 8);
            const data_at = at + 10;
            if (data_at + rdlen > r.msg.len) return error.Malformed;
            r.pos = data_at + rdlen;
            const data = r.msg[data_at..r.pos];
            switch (rtype) {
                1 => if (data.len == 4) return .{ .ip = pattern.ipFromV4(data[0..4].*), .ttl = ttl },
                28 => if (data.len == 16) return .{ .ip = pattern.ipFromV6(data[0..16].*), .ttl = ttl },
                else => {},
            }
        }
        return null;
    }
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

/// Remembers the most recent `capacity` address-to-name pairs. Inserting a
/// known address replaces its name; when full, the oldest pair goes. All
/// memory is reserved up front, so learning a name never allocates.
pub fn NameCache(comptime capacity: u16) type {
    return struct {
        const Self = @This();

        mutex: Io.Mutex = .init,
        index: std.AutoArrayHashMapUnmanaged(Ip, u16) = .empty,
        slots: [capacity]struct { ip: Ip, name: Name } = undefined,
        used: u16 = 0,
        oldest: u16 = 0,

        pub fn init(gpa: std.mem.Allocator) !Self {
            var self: Self = .{};
            try self.index.ensureTotalCapacity(gpa, capacity);
            return self;
        }

        pub fn deinit(self: *Self, gpa: std.mem.Allocator) void {
            self.index.deinit(gpa);
        }

        pub fn put(self: *Self, io: Io, ip: Ip, name: []const u8) void {
            if (name.len > max_name_len) return;
            self.mutex.lockUncancelable(io);
            defer self.mutex.unlock(io);
            const slot = self.index.get(ip) orelse blk: {
                const s = if (self.used < capacity) s: {
                    self.used += 1;
                    break :s self.used - 1;
                } else s: {
                    const s = self.oldest;
                    self.oldest = (s + 1) % capacity;
                    _ = self.index.swapRemove(self.slots[s].ip);
                    break :s s;
                };
                self.index.putAssumeCapacity(ip, s);
                break :blk s;
            };
            const entry = &self.slots[slot];
            entry.ip = ip;
            @memcpy(entry.name.buf[0..name.len], name);
            entry.name.len = @intCast(name.len);
        }

        /// Copies the name for `ip` into `out` (the cache may change after the lock is released).
        pub fn get(self: *Self, io: Io, ip: Ip, out: *Name) ?[]const u8 {
            self.mutex.lockUncancelable(io);
            defer self.mutex.unlock(io);
            const slot = self.index.get(ip) orelse return null;
            out.* = self.slots[slot].name;
            return out.slice();
        }

        /// Records every address in a DNS response under the name that was asked for.
        pub fn learn(self: *Self, io: Io, msg: []const u8) usize {
            var r = Response.parse(msg) catch return 0;
            var n: usize = 0;
            while (r.next() catch return n) |rec| : (n += 1) self.put(io, rec.ip, r.question.slice());
            return n;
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
    try testing.expectEqual(@as(u32, 256), a.ttl);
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

test "cache learns, replaces and evicts" {
    const io = testing.io;
    var cache: NameCache(2) = try .init(testing.allocator);
    defer cache.deinit(testing.allocator);
    var name: Name = .{};

    try testing.expectEqual(@as(usize, 2), cache.learn(io, &sample_response));
    try testing.expectEqualStrings("www.example.com", cache.get(io, pattern.parseIp("93.184.216.34").?, &name).?);

    cache.put(io, 1, "one.test");
    try testing.expectEqual(@as(?[]const u8, null), cache.get(io, pattern.parseIp("93.184.216.34").?, &name));
    cache.put(io, 1, "uno.test");
    try testing.expectEqualStrings("uno.test", cache.get(io, 1, &name).?);
    cache.put(io, 2, "two.test");
    cache.put(io, 3, "three.test");
    try testing.expectEqual(@as(?[]const u8, null), cache.get(io, 1, &name)); // oldest went first
    try testing.expectEqualStrings("two.test", cache.get(io, 2, &name).?);
    try testing.expectEqualStrings("three.test", cache.get(io, 3, &name).?);
}
