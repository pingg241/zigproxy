//! What Windows interception does with outbound UDP, apart from WinDivert:
//! which datagrams the UDP relay carries, and whose they are. A carried
//! datagram never goes out as it was; its replies are delivered by building
//! them afresh and injecting them as if they had arrived.

const std = @import("std");
const Allocator = std.mem.Allocator;
const core = @import("core");
const ip = core.ip;
const Endpoint = ip.Endpoint;
const Reflector = @import("Reflector.zig");

const Owner = Reflector.Owner;

/// Whether a datagram the driver diverted is one for the relay, before
/// asking who sent it. Broadcast, multicast and address configuration
/// (DHCP) belong to the local network and are left alone; so is loopback
/// unless asked for.
pub fn wanted(p: ip.Packet, seen: Reflector.Seen, with_loopback: bool) bool {
    if (p.protocol() != .udp or !seen.outbound) return false;
    const dst = p.dst();
    if (!unicast(dst) or (dst.isLoopback() and !with_loopback)) return false;
    return switch (dst.port) {
        67, 68, 546, 547 => false,
        else => true,
    };
}

fn unicast(e: Endpoint) bool {
    const unspecified = std.mem.allEqual(u8, if (e.isV4()) e.addr[12..] else &e.addr, 0);
    // 224.0.0.0 and up: multicast, reserved and the broadcast address.
    return !unspecified and if (e.isV4()) e.addr[12] < 224 else e.addr[0] != 0xff;
}

/// Who sends from each application endpoint. The system's UDP table is
/// asked once per endpoint every `ttl_s` seconds, not once per datagram;
/// an endpoint changes hands only when one program closes its socket and
/// another binds the same port, which the expiry catches up with.
pub const Owners = struct {
    entries: std.AutoHashMapUnmanaged(Endpoint, Entry) = .empty,

    pub const ttl_s = 10;
    const max_entries = 4096;

    /// What an owner lookup tells: who, and for a process, its executable
    /// ("" if it cannot be read). `fresh` if the table was just asked.
    pub const Known = struct { owner: Owner, exe: []const u8 = "", fresh: bool = false };

    const Entry = struct { known: Known, until_s: i64 };

    pub fn deinit(o: *Owners, gpa: Allocator) void {
        var it = o.entries.valueIterator();
        while (it.next()) |e| gpa.free(e.known.exe);
        o.entries.deinit(gpa);
    }

    /// Who sends from `app`: remembered, or `intercept.udpOwner(app,
    /// exe_buf)` asked. The answer is valid until the next call.
    pub fn get(o: *Owners, gpa: Allocator, now_s: i64, app: Endpoint, intercept: anytype) Known {
        if (o.entries.getPtr(app)) |e| {
            if (e.until_s > now_s) return e.known;
            gpa.free(e.known.exe);
            _ = o.entries.remove(app);
        }
        var exe_buf: [1024]u8 = undefined;
        const asked: Known = intercept.udpOwner(app, &exe_buf);
        if (o.entries.count() >= max_entries) o.prune(gpa, now_s);
        const exe = gpa.dupe(u8, asked.exe) catch return .{ .owner = asked.owner, .fresh = true };
        const known: Known = .{ .owner = asked.owner, .exe = exe };
        o.entries.putNoClobber(gpa, app, .{ .known = known, .until_s = now_s + ttl_s }) catch {
            gpa.free(exe);
            return .{ .owner = asked.owner, .fresh = true };
        };
        var answer = known;
        answer.fresh = true;
        return answer;
    }

    /// Forgets expired entries, or all of them if none has expired.
    fn prune(o: *Owners, gpa: Allocator, now_s: i64) void {
        var it = o.entries.iterator();
        var removed = false;
        while (it.next()) |e| if (e.value_ptr.until_s <= now_s) {
            gpa.free(e.value_ptr.known.exe);
            o.entries.removeByPtr(e.key_ptr);
            removed = true;
        };
        if (removed) return;
        var all = o.entries.valueIterator();
        while (all.next()) |e| gpa.free(e.known.exe);
        o.entries.clearRetainingCapacity();
    }
};

// ------------------------------------------------------------------ tests ---

const testing = std.testing;

fn v4(bytes: [4]u8, port: u16) Endpoint {
    return .{ .addr = ip.mapped_prefix ++ bytes, .port = port };
}

const game = v4(.{ 10, 0, 0, 2 }, 50000);
const out: Reflector.Seen = .{ .outbound = true, .loopback = false };

fn datagram(buf: []u8, dst: Endpoint) ip.Packet {
    return ip.udp(buf, if (dst.isV4()) game else .{ .addr = @splat(0), .port = 50000 }, dst, "x").?;
}

test "unicast datagrams out are wanted; the local network's are not" {
    var buf: [64]u8 = undefined;
    try testing.expect(wanted(datagram(&buf, v4(.{ 1, 1, 1, 1 }, 53)), out, false));
    try testing.expect(!wanted(datagram(&buf, v4(.{ 1, 1, 1, 1 }, 53)), .{ .outbound = false, .loopback = false }, false));
    for ([_]Endpoint{
        v4(.{ 255, 255, 255, 255 }, 9), // broadcast
        v4(.{ 239, 255, 255, 250 }, 1900), // multicast (SSDP)
        v4(.{ 0, 0, 0, 0 }, 9),
        v4(.{ 192, 168, 1, 1 }, 67), // DHCP
    }) |dst| try testing.expect(!wanted(datagram(&buf, dst), out, false));

    var mdns: [16]u8 = @splat(0);
    mdns[0] = 0xff;
    mdns[1] = 0x02;
    mdns[15] = 0xfb;
    try testing.expect(!wanted(datagram(&buf, .{ .addr = mdns, .port = 5353 }), out, false));
    var global: [16]u8 = @splat(0);
    global[0] = 0x20;
    global[1] = 0x01;
    global[15] = 1;
    try testing.expect(wanted(datagram(&buf, .{ .addr = global, .port = 443 }), out, false));

    const local = v4(.{ 127, 0, 0, 1 }, 53);
    try testing.expect(!wanted(datagram(&buf, local), out, false));
    try testing.expect(wanted(datagram(&buf, local), out, true));
}

const Table = struct {
    asked: usize = 0,
    fn udpOwner(t: *Table, a: Endpoint, exe_buf: []u8) Owners.Known {
        t.asked += 1;
        const exe = "C:\\Apps\\game.exe";
        @memcpy(exe_buf[0..exe.len], exe);
        return .{ .owner = .{ .process = a.port }, .exe = exe_buf[0..exe.len] };
    }
};

test "an endpoint's owner is asked for once per expiry" {
    var owners: Owners = .{};
    defer owners.deinit(testing.allocator);
    var table: Table = .{};
    for (0..3) |i| {
        const k = owners.get(testing.allocator, 100, game, &table);
        try testing.expectEqual(Owner{ .process = 50000 }, k.owner);
        try testing.expectEqualStrings("C:\\Apps\\game.exe", k.exe);
        try testing.expectEqual(i == 0, k.fresh);
    }
    try testing.expectEqual(1, table.asked);
    _ = owners.get(testing.allocator, 100 + Owners.ttl_s, game, &table);
    try testing.expectEqual(2, table.asked);
}

test "a full cache forgets expired endpoints first" {
    var owners: Owners = .{};
    defer owners.deinit(testing.allocator);
    var table: Table = .{};
    for (0..Owners.max_entries) |i| _ = owners.get(testing.allocator, @intCast(i % 2), v4(.{ 10, 0, 0, 2 }, @intCast(i)), &table);
    // At ttl, those asked at 0 have expired, those asked at 1 not.
    _ = owners.get(testing.allocator, Owners.ttl_s, v4(.{ 10, 0, 0, 3 }, 1), &table);
    try testing.expectEqual(Owners.max_entries / 2 + 1, owners.entries.count());
}
