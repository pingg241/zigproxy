//! Learns host names from DNS answers seen anywhere on the host, so rules
//! can match names and proxies can be asked for names, whoever resolved
//! them (libc, systemd-resolved, a browser's own resolver).
//!
//! A packet socket with a classic BPF filter receives only UDP from port 53,
//! IPv4 or IPv6, so nothing else is copied to userspace. Sniffing is passive:
//! it never delays or alters a lookup.

const std = @import("std");
const Io = std.Io;
const net = Io.net;
const linux = std.os.linux;

const log = std.log.scoped(.dns);

pub const OpenError = error{ PermissionDenied, Unsupported };

/// A socket receiving DNS responses at the network layer (no link header).
/// It is read as a file: packet sockets refuse the flags `recvmsg` gets.
pub fn open() OpenError!Io.File {
    const proto = std.mem.nativeToBig(u16, linux.ETH.P.ALL);
    const rc = linux.socket(linux.AF.PACKET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, proto);
    switch (linux.errno(rc)) {
        .SUCCESS => {},
        .PERM, .ACCES => return error.PermissionDenied,
        else => return error.Unsupported,
    }
    const fd: linux.fd_t = @intCast(rc);
    errdefer _ = linux.close(fd);
    const prog: Fprog = .{ .len = filter.len, .filter = &filter };
    if (linux.errno(linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.ATTACH_FILTER, std.mem.asBytes(&prog), @sizeOf(Fprog))) != .SUCCESS)
        return error.Unsupported;
    return .{ .handle = fd, .flags = .{ .nonblocking = false } };
}

/// Feeds every DNS message received to `learn` until canceled.
pub fn run(io: Io, socket: Io.File, context: anytype, comptime learn: fn (@TypeOf(context), []const u8) void) Io.Cancelable!void {
    var buf: [64 * 1024]u8 = undefined;
    while (true) {
        var data: [1][]u8 = .{&buf};
        const n = socket.readStreaming(io, &data) catch |err| switch (err) {
            error.Canceled => |e| return e,
            else => {
                log.warn("sniffer stopped: {t}", .{err});
                return;
            },
        };
        if (payload(buf[0..n])) |msg| learn(context, msg);
    }
}

/// The UDP payload of an IPv4 or IPv6 packet, if it has one.
pub fn payload(packet: []const u8) ?[]const u8 {
    if (packet.len < 1) return null;
    const udp_at: usize = switch (packet[0] >> 4) {
        4 => @as(usize, packet[0] & 0x0f) * 4,
        6 => 40,
        else => return null,
    };
    if (packet.len < udp_at + 8) return null;
    return packet[udp_at + 8 ..];
}

const Filter = extern struct { code: u16, jt: u8, jf: u8, k: u32 };
const Fprog = extern struct { len: u16, filter: [*]const Filter };

fn op(code: u16, jt: u8, jf: u8, k: u32) Filter {
    return .{ .code = code, .jt = jt, .jf = jf, .k = k };
}

// Classic BPF opcodes used below.
const ld_b_abs = 0x30;
const ld_h_abs = 0x28;
const ld_h_ind = 0x48;
const ldx_b_msh = 0xb1;
const and_k = 0x54;
const jeq_k = 0x15;
const jset_k = 0x45;
const ret_k = 0x06;

/// Accepts unfragmented UDP from port 53. Offsets count from the IP header.
const filter = [_]Filter{
    op(ld_b_abs, 0, 0, 0), //       0  A = version/IHL
    op(and_k, 0, 0, 0xf0), //       1
    op(jeq_k, 8, 0, 0x60), //       2  IPv6 -> 11
    op(jeq_k, 0, 12, 0x40), //      3  not IPv4 -> drop
    op(ld_b_abs, 0, 0, 9), //       4  protocol
    op(jeq_k, 0, 10, 17), //        5  not UDP -> drop
    op(ld_h_abs, 0, 0, 6), //       6  flags / fragment offset
    op(jset_k, 8, 0, 0x1fff), //    7  a later fragment -> drop
    op(ldx_b_msh, 0, 0, 0), //      8  X = header length
    op(ld_h_ind, 0, 0, 0), //       9  UDP source port
    op(jeq_k, 4, 5, 53), //        10  53 -> accept, else drop
    op(ld_b_abs, 0, 0, 6), //      11  IPv6 next header
    op(jeq_k, 0, 3, 17), //        12  not UDP -> drop
    op(ld_h_abs, 0, 0, 40), //     13  UDP source port
    op(jeq_k, 0, 1, 53), //        14  53 -> accept, else drop
    op(ret_k, 0, 0, 0xffff), //    15  accept
    op(ret_k, 0, 0, 0), //         16  drop
};

const testing = std.testing;

test "payload follows the IP header" {
    var v4: [28 + 3]u8 = @splat(0);
    v4[0] = 0x45;
    @memcpy(v4[28..], "dns");
    try testing.expectEqualStrings("dns", payload(&v4).?);
    var v6: [48 + 2]u8 = @splat(0);
    v6[0] = 0x60;
    @memcpy(v6[48..], "ok");
    try testing.expectEqualStrings("ok", payload(&v6).?);
    try testing.expectEqual(null, payload(&.{0x45}));
}

test "only answers from port 53 get through" {
    if (linux.geteuid() != 0) return error.SkipZigTest;
    const io = testing.io;
    const sniffer = try open();
    defer sniffer.close(io);

    const dns_addr: net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 2 }, .port = 53 } };
    const dns = try dns_addr.bind(io, .{ .mode = .dgram });
    defer dns.close(io);
    const other_addr: net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 2 }, .port = 0 } };
    const other = try other_addr.bind(io, .{ .mode = .dgram });
    defer other.close(io);
    const client_addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    const client = try client_addr.bind(io, .{ .mode = .dgram });
    defer client.close(io);

    try other.send(io, &client.address, "noise");
    try dns.send(io, &client.address, "answer");

    // Loopback shows each packet twice (out and in); the noise never appears.
    var buf: [2048]u8 = undefined;
    for (0..2) |_| {
        var data: [1][]u8 = .{&buf};
        const n = try sniffer.readStreaming(io, &data);
        try testing.expectEqualStrings("answer", payload(buf[0..n]).?);
    }
}
