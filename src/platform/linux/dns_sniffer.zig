//! Sees DNS queries and answers anywhere on the host, so host names can be
//! learned whoever resolved them (libc, systemd-resolved, a browser's own
//! resolver), and answers checked against queries.
//!
//! A packet socket with a classic BPF filter receives only UDP to or from
//! port 53, IPv4 or IPv6, so nothing else is copied to userspace. Sniffing
//! is passive: it never delays or alters a lookup.

const std = @import("std");
const Io = std.Io;
const net = Io.net;
const linux = std.os.linux;
const Datagram = @import("core").ip.Datagram;

const log = std.log.scoped(.dns);

pub const OpenError = error{ PermissionDenied, Unsupported };

/// A socket receiving DNS packets at the network layer (no link header).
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

/// Feeds every DNS packet received to `seen` until canceled.
pub fn run(io: Io, socket: Io.File, context: anytype, comptime seen: fn (@TypeOf(context), []const u8) void) Io.Cancelable!void {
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
        seen(context, buf[0..n]);
    }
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

/// Accepts unfragmented UDP to or from port 53. Offsets count from the IP header.
const filter = [_]Filter{
    op(ld_b_abs, 0, 0, 0), //       0  A = version/IHL
    op(and_k, 0, 0, 0xf0), //       1
    op(jeq_k, 10, 0, 0x60), //      2  IPv6 -> 13
    op(jeq_k, 0, 16, 0x40), //      3  not IPv4 -> drop
    op(ld_b_abs, 0, 0, 9), //       4  protocol
    op(jeq_k, 0, 14, 17), //        5  not UDP -> drop
    op(ld_h_abs, 0, 0, 6), //       6  flags / fragment offset
    op(jset_k, 12, 0, 0x1fff), //   7  a later fragment -> drop
    op(ldx_b_msh, 0, 0, 0), //      8  X = header length
    op(ld_h_ind, 0, 0, 0), //       9  UDP source port
    op(jeq_k, 8, 0, 53), //        10  53 -> accept
    op(ld_h_ind, 0, 0, 2), //      11  UDP destination port
    op(jeq_k, 6, 7, 53), //        12  53 -> accept, else drop
    op(ld_b_abs, 0, 0, 6), //      13  IPv6 next header
    op(jeq_k, 0, 5, 17), //        14  not UDP -> drop
    op(ld_h_abs, 0, 0, 40), //     15  UDP source port
    op(jeq_k, 2, 0, 53), //        16  53 -> accept
    op(ld_h_abs, 0, 0, 42), //     17  UDP destination port
    op(jeq_k, 0, 1, 53), //        18  53 -> accept, else drop
    op(ret_k, 0, 0, 0xffff), //    19  accept
    op(ret_k, 0, 0, 0), //         20  drop
};

const testing = std.testing;

test "only datagrams to or from port 53 get through" {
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
    try client.send(io, &dns.address, "query");
    try dns.send(io, &client.address, "answer");

    // Loopback shows each packet twice (out and in); the noise never appears.
    var buf: [2048]u8 = undefined;
    for ([_][]const u8{ "query", "query", "answer", "answer" }) |expect| {
        var data: [1][]u8 = .{&buf};
        const n = try sniffer.readStreaming(io, &data);
        const d = Datagram.of(buf[0..n]).?;
        try testing.expectEqualStrings(expect, d.payload);
        try testing.expectEqual(@as(u16, 53), if (expect[0] == 'q') d.dst.port else d.src.port);
    }
}
