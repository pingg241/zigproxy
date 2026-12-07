//! IPv4 and IPv6 packets carrying TCP or UDP, as packet-level interceptors
//! see them: read the endpoints, rewrite them in place, recompute checksums.
//! Only what interception needs: no options are interpreted, IPv6 extension
//! headers and later fragments are left alone (`parse` returns null).

const std = @import("std");

pub const Protocol = enum(u8) { tcp = 6, udp = 17, _ };

/// An address (IPv4 as ::ffff:a.b.c.d) and port, both as on the wire.
pub const Endpoint = struct {
    addr: [16]u8,
    port: u16,

    pub fn of(a: std.Io.net.IpAddress) Endpoint {
        return switch (a) {
            .ip4 => |v4| .{ .addr = mapped_prefix ++ v4.bytes, .port = v4.port },
            .ip6 => |v6| .{ .addr = v6.bytes, .port = v6.port },
        };
    }

    pub fn isV4(e: Endpoint) bool {
        return std.mem.eql(u8, e.addr[0..12], &mapped_prefix);
    }

    pub fn isLoopback(e: Endpoint) bool {
        return if (e.isV4()) e.addr[12] == 127 else std.mem.eql(u8, &e.addr, &(@as([15]u8, @splat(0)) ++ [_]u8{1}));
    }
};

pub const mapped_prefix = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };

pub const TcpFlags = packed struct(u8) {
    fin: bool = false,
    syn: bool = false,
    rst: bool = false,
    psh: bool = false,
    ack: bool = false,
    urg: bool = false,
    ece: bool = false,
    cwr: bool = false,
};

/// Where the parts of a packet are.
const Layout = struct {
    v6: bool,
    protocol: Protocol,
    /// Offset of the TCP or UDP header.
    transport: usize,
    /// Offset of the payload.
    payload: usize,
    /// Length of the packet as its IP header gives it; anything after is not part of it.
    len: usize,

    fn of(bytes: []const u8) ?Layout {
        if (bytes.len < 1) return null;
        var l: Layout = switch (bytes[0] >> 4) {
            4 => l: {
                if (bytes.len < 20) return null;
                const ihl = @as(usize, bytes[0] & 0x0f) * 4;
                const len = std.mem.readInt(u16, bytes[2..4], .big);
                if (ihl < 20 or len < ihl or bytes.len < len) return null;
                // A later fragment has no transport header.
                if (std.mem.readInt(u16, bytes[6..8], .big) & 0x1fff != 0) return null;
                break :l .{ .v6 = false, .protocol = @fromBackingInt(@intCast(bytes[9])), .transport = ihl, .payload = 0, .len = len };
            },
            6 => l: {
                if (bytes.len < 40) return null;
                const len = 40 + @as(usize, std.mem.readInt(u16, bytes[4..6], .big));
                if (bytes.len < len) return null;
                break :l .{ .v6 = true, .protocol = @fromBackingInt(@intCast(bytes[6])), .transport = 40, .payload = 0, .len = len };
            },
            else => return null,
        };
        const header: usize = switch (l.protocol) {
            .udp => 8,
            .tcp => if (l.len >= l.transport + 20) @as(usize, bytes[l.transport + 12] >> 4) * 4 else return null,
            _ => return null,
        };
        // A TCP header shorter than its fixed part would put the checksum
        // past the packet.
        if (header < 8 or (l.protocol == .tcp and header < 20)) return null;
        l.payload = l.transport + header;
        if (l.len < l.payload) return null;
        return l;
    }

    const Side = enum { src, dst };

    fn addrAt(l: Layout, side: Side) usize {
        return if (l.v6) (if (side == .src) 8 else 24) else (if (side == .src) 12 else 16);
    }

    fn portAt(l: Layout, side: Side) usize {
        return l.transport + @as(usize, if (side == .src) 0 else 2);
    }

    fn endpoint(l: Layout, bytes: []const u8, side: Side) Endpoint {
        const a = l.addrAt(side);
        return .{
            .addr = if (l.v6) bytes[a..][0..16].* else mapped_prefix ++ bytes[a..][0..4].*,
            .port = std.mem.readInt(u16, bytes[l.portAt(side)..][0..2], .big),
        };
    }
};

/// A UDP datagram as seen on the wire: who sent what to whom.
pub const Datagram = struct {
    src: Endpoint,
    dst: Endpoint,
    payload: []const u8,

    /// Null unless `bytes` is a UDP packet.
    pub fn of(bytes: []const u8) ?Datagram {
        const l = Layout.of(bytes) orelse return null;
        if (l.protocol != .udp) return null;
        return .{ .src = l.endpoint(bytes, .src), .dst = l.endpoint(bytes, .dst), .payload = bytes[l.payload..l.len] };
    }
};

/// A TCP or UDP packet that can be rewritten in place.
pub const Packet = struct {
    bytes: []u8,
    layout: Layout,

    /// `bytes` may run past the packet (link padding); the view stops where the packet does.
    pub fn parse(bytes: []u8) ?Packet {
        const layout = Layout.of(bytes) orelse return null;
        return .{ .bytes = bytes[0..layout.len], .layout = layout };
    }

    pub fn protocol(p: Packet) Protocol {
        return p.layout.protocol;
    }

    pub fn isV6(p: Packet) bool {
        return p.layout.v6;
    }

    pub fn src(p: Packet) Endpoint {
        return p.endpoint(.src);
    }

    pub fn dst(p: Packet) Endpoint {
        return p.endpoint(.dst);
    }

    pub fn setSrc(p: Packet, e: Endpoint) void {
        p.setEndpoint(.src, e);
    }

    pub fn setDst(p: Packet, e: Endpoint) void {
        p.setEndpoint(.dst, e);
    }

    /// TCP flags; all clear for UDP.
    pub fn tcpFlags(p: Packet) TcpFlags {
        return if (p.layout.protocol == .tcp) @bitCast(p.bytes[p.layout.transport + 13]) else .{};
    }

    pub fn payload(p: Packet) []u8 {
        return p.bytes[p.layout.payload..];
    }

    /// Whether more of the datagram follows in other fragments (IPv4; an
    /// IPv6 fragment is not parsed at all).
    pub fn isFragment(p: Packet) bool {
        return !p.layout.v6 and p.bytes[6] & 0x20 != 0;
    }

    fn endpoint(p: Packet, side: Layout.Side) Endpoint {
        return p.layout.endpoint(p.bytes, side);
    }

    /// An IPv4 packet only takes IPv4 endpoints.
    fn setEndpoint(p: Packet, side: Layout.Side, e: Endpoint) void {
        const a = p.layout.addrAt(side);
        if (p.layout.v6) p.bytes[a..][0..16].* = e.addr else p.bytes[a..][0..4].* = e.addr[12..16].*;
        std.mem.writeInt(u16, p.bytes[p.layout.portAt(side)..][0..2], e.port, .big);
    }

    /// Recomputes the IPv4 header checksum and the TCP or UDP checksum.
    pub fn fixChecksums(p: Packet) void {
        const b = p.bytes;
        const t = p.layout.transport;
        const segment = b[t..];
        var sum: Sum = .{};
        if (p.layout.v6) {
            sum.add(b[8..40]); // source and destination
            sum.addWord(@truncate(segment.len >> 16));
            sum.addWord(@truncate(segment.len));
            sum.addWord(@backingInt(p.layout.protocol));
        } else {
            b[10] = 0;
            b[11] = 0;
            var header: Sum = .{};
            header.add(b[0..t]);
            std.mem.writeInt(u16, b[10..12], header.finish(), .big);
            sum.add(b[12..20]);
            sum.addWord(@backingInt(p.layout.protocol));
            sum.addWord(@intCast(segment.len));
        }
        const at: usize = if (p.layout.protocol == .tcp) 16 else 6;
        segment[at] = 0;
        segment[at + 1] = 0;
        sum.add(segment);
        var check = sum.finish();
        // In UDP a zero checksum means "none"; the same value is sent as all ones.
        if (check == 0 and p.layout.protocol == .udp) check = 0xffff;
        std.mem.writeInt(u16, segment[at..][0..2], check, .big);
    }
};

/// Builds into `out` the reset that refuses the connection `syn` opens, as
/// its destination would send it. `out` needs room for 60 bytes.
pub fn refuse(syn: Packet, out: []u8) Packet {
    const p = build(out, syn.layout.v6, .tcp, 20, 0).?;
    const seq = std.mem.readInt(u32, syn.bytes[syn.layout.transport + 4 ..][0..4], .big);
    const tcp = p.bytes[p.layout.transport..];
    std.mem.writeInt(u32, tcp[8..12], seq +% 1, .big);
    tcp[12] = 5 << 4;
    tcp[13] = @bitCast(TcpFlags{ .rst = true, .ack = true });
    p.setSrc(syn.dst());
    p.setDst(syn.src());
    p.fixChecksums();
    return p;
}

/// Builds into `out` a UDP datagram from `src` to `dst`, which must both be
/// IPv4 or both IPv6. Null if it does not fit in `out` or in one packet.
pub fn udp(out: []u8, src: Endpoint, dst: Endpoint, data: []const u8) ?Packet {
    std.debug.assert(src.isV4() == dst.isV4());
    const p = build(out, !src.isV4(), .udp, 8, data.len) orelse return null;
    std.mem.writeInt(u16, p.bytes[p.layout.transport + 4 ..][0..2], @intCast(8 + data.len), .big);
    @memcpy(p.payload(), data);
    p.setSrc(src);
    p.setDst(dst);
    p.fixChecksums();
    return p;
}

/// A new packet in `out`: its IP header, and a zeroed transport header of
/// `header` bytes before `data_len` bytes of payload.
fn build(out: []u8, v6: bool, protocol: Protocol, header: usize, data_len: usize) ?Packet {
    const ip_len: usize = if (v6) 40 else 20;
    const len = ip_len + header + data_len;
    // An IPv4 length counts the whole packet; an IPv6 one, what follows its header.
    if (len > out.len or (if (v6) len - ip_len else len) > std.math.maxInt(u16)) return null;
    const b = out[0..len];
    @memset(b[0 .. ip_len + header], 0);
    if (v6) {
        b[0] = 0x60;
        std.mem.writeInt(u16, b[4..6], @intCast(len - ip_len), .big);
        b[6] = @backingInt(protocol);
        b[7] = 64;
    } else {
        b[0] = 0x45;
        std.mem.writeInt(u16, b[2..4], @intCast(len), .big);
        b[8] = 64;
        b[9] = @backingInt(protocol);
    }
    return .{ .bytes = b, .layout = .{ .v6 = v6, .protocol = protocol, .transport = ip_len, .payload = ip_len + header, .len = len } };
}

/// The Internet checksum (RFC 1071).
const Sum = struct {
    acc: u64 = 0,

    fn add(s: *Sum, bytes: []const u8) void {
        var i: usize = 0;
        while (i + 1 < bytes.len) : (i += 2) s.acc += std.mem.readInt(u16, bytes[i..][0..2], .big);
        if (i < bytes.len) s.acc += @as(u16, bytes[i]) << 8;
    }

    fn addWord(s: *Sum, w: u16) void {
        s.acc += w;
    }

    fn finish(s: Sum) u16 {
        var acc = s.acc;
        while (acc >> 16 != 0) acc = (acc & 0xffff) + (acc >> 16);
        return ~@as(u16, @intCast(acc));
    }
};

// ------------------------------------------------------------------ tests ---

const testing = std.testing;

/// A SYN from 10.0.0.2:40000 to 93.184.216.34:443, checksums as a real
/// stack computed them.
const syn4 = [_]u8{
    0x45, 0x00, 0x00, 0x28, 0x12, 0x34, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00, // IPv4, checksum zeroed
    10, 0, 0, 2, 93, 184, 216, 34, //
    0x9c, 0x40, 0x01, 0xbb, 0, 0, 0, 1, 0, 0, 0, 0, // ports, seq, ack
    0x50, 0x02, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, // offset 5, SYN, window, checksum, urgent
};

/// Verifies checksums the way a receiver does: summing over them gives 0.
fn checksumsHold(p: Packet) !void {
    const b = p.bytes;
    if (!p.layout.v6) {
        var h: Sum = .{};
        h.add(b[0..p.layout.transport]);
        try testing.expectEqual(@as(u16, 0), h.finish());
    }
    var s: Sum = .{};
    const segment = b[p.layout.transport..];
    if (p.layout.v6) {
        s.add(b[8..40]);
        s.addWord(@intCast(segment.len));
    } else {
        s.add(b[12..20]);
        s.addWord(@intCast(segment.len));
    }
    s.addWord(@backingInt(p.layout.protocol));
    s.add(segment);
    try testing.expectEqual(@as(u16, 0), s.finish());
}

test "reads and rewrites IPv4 TCP endpoints" {
    var bytes = syn4;
    const p = Packet.parse(&bytes).?;
    try testing.expectEqual(Protocol.tcp, p.protocol());
    try testing.expectEqual(TcpFlags{ .syn = true }, p.tcpFlags());
    try testing.expectEqual(@as(u16, 40000), p.src().port);
    try testing.expectEqualSlices(u8, &(mapped_prefix ++ [_]u8{ 93, 184, 216, 34 }), &p.dst().addr);

    const relay: Endpoint = .{ .addr = mapped_prefix ++ [_]u8{ 127, 0, 0, 1 }, .port = 24010 };
    p.setDst(relay);
    p.fixChecksums();
    try testing.expectEqual(relay, p.dst());
    try testing.expect(p.dst().isLoopback());
    try checksumsHold(p);
}

test "IPv6 UDP: endpoints, payload and checksum" {
    var bytes: [48 + 5]u8 = @splat(0);
    bytes[0] = 0x60;
    std.mem.writeInt(u16, bytes[4..6], 8 + 5, .big);
    bytes[6] = 17;
    bytes[23] = 1; // src ::1
    bytes[24] = 0x20; // dst 2001::53
    bytes[25] = 0x01;
    bytes[39] = 0x53;
    std.mem.writeInt(u16, bytes[40..42], 53, .big);
    std.mem.writeInt(u16, bytes[42..44], 5353, .big);
    std.mem.writeInt(u16, bytes[44..46], 8 + 5, .big);
    @memcpy(bytes[48..], "hello");

    const p = Packet.parse(&bytes).?;
    try testing.expect(p.isV6() and p.src().isLoopback() and !p.dst().isLoopback());
    try testing.expectEqualStrings("hello", p.payload());
    const d = Datagram.of(&bytes).?;
    try testing.expectEqualStrings("hello", d.payload);
    try testing.expectEqual(p.src(), d.src);
    try testing.expectEqual(5353, d.dst.port);
    // Padding after the packet is not payload.
    var padded = bytes ++ @as([6]u8, @splat(0));
    try testing.expectEqualStrings("hello", Packet.parse(&padded).?.payload());
    p.fixChecksums();
    try checksumsHold(p);
}

test "fragments, other protocols and short packets are not parsed" {
    var frag = syn4;
    frag[7] = 0x10; // fragment offset 16
    try testing.expectEqual(null, Packet.parse(&frag));
    var icmp = syn4;
    icmp[9] = 1;
    try testing.expectEqual(null, Packet.parse(&icmp));
    var short = syn4;
    try testing.expectEqual(null, Packet.parse(short[0..30]));
    try testing.expectEqual(null, Datagram.of(&syn4));
    var lying = syn4;
    lying[3] = 0x30; // claims 48 bytes
    try testing.expectEqual(null, Packet.parse(&lying));
    // A TCP header shorter than 20 bytes, in a packet that ends with it:
    // its checksum would lie past the end.
    var stub = syn4;
    stub[3] = 34;
    stub[32] = 2 << 4;
    try testing.expectEqual(null, Packet.parse(stub[0..34]));
}

test "a SYN is refused with a reset from its destination" {
    var bytes = syn4;
    const syn = Packet.parse(&bytes).?;
    var out: [60]u8 = undefined;
    const r = refuse(syn, &out);
    try testing.expectEqual(40, r.bytes.len);
    try testing.expectEqual(TcpFlags{ .rst = true, .ack = true }, r.tcpFlags());
    try testing.expectEqual(syn.dst(), r.src());
    try testing.expectEqual(syn.src(), r.dst());
    try testing.expectEqual(2, std.mem.readInt(u32, r.bytes[28..32], .big)); // acknowledges the SYN
    try checksumsHold(r);
    try testing.expectEqual(r.layout, Packet.parse(r.bytes).?.layout);
}

test "UDP datagrams are built either way round" {
    var out: [64]u8 = undefined;
    const a: Endpoint = .{ .addr = mapped_prefix ++ [_]u8{ 10, 0, 0, 2 }, .port = 5000 };
    const b: Endpoint = .{ .addr = mapped_prefix ++ [_]u8{ 1, 1, 1, 1 }, .port = 53 };
    const p = udp(&out, b, a, "answer").?;
    try testing.expectEqual(b, p.src());
    try testing.expectEqual(a, p.dst());
    const d = Datagram.of(p.bytes).?;
    try testing.expectEqualStrings("answer", d.payload);
    try testing.expectEqual(b, d.src);
    try testing.expectEqual(a, d.dst);
    try checksumsHold(p);
    try testing.expectEqual(p.layout, Packet.parse(p.bytes).?.layout);
    try testing.expect(!p.isFragment());

    var one: [16]u8 = @splat(0);
    one[15] = 1;
    const v6 = udp(&out, .{ .addr = one, .port = 53 }, .{ .addr = one, .port = 5000 }, "x").?;
    try testing.expectEqual(49, v6.bytes.len);
    try checksumsHold(v6);
    try testing.expectEqual(v6.layout, Packet.parse(v6.bytes).?.layout);

    try testing.expectEqual(null, udp(out[0..30], b, a, "answer")); // no room
}
