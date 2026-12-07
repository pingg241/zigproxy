//! Which process holds a TCP socket, through libproc: every process's
//! sockets are walked until one has the given ends. Slow next to a table
//! lookup, but done once per connection.
//!
//! The layouts are those of the SDK's <sys/proc_info.h>, the same on
//! x86_64 and arm64; the offsets below were taken from it and are pinned
//! by the tests.

const std = @import("std");
const net = std.Io.net;

/// Room for a walk: every pid, and one process's descriptors.
pub const Scratch = struct {
    pids: [8192]c_int,
    fds: [16384]FdInfo,
};

/// The process with a TCP socket from `local` to `remote`.
pub fn tcpOwner(s: *Scratch, local: net.IpAddress, remote: net.IpAddress) ?u32 {
    const n = proc_listallpids(&s.pids, @sizeOf(@TypeOf(s.pids)));
    if (n <= 0) return null;
    for (s.pids[0..@min(@as(usize, @intCast(n)), s.pids.len)]) |pid| {
        if (pid <= 0) continue;
        const bytes = proc_pidinfo(pid, proc_pidlistfds, 0, &s.fds, @sizeOf(@TypeOf(s.fds)));
        if (bytes <= 0) continue;
        for (s.fds[0 .. @as(usize, @intCast(bytes)) / @sizeOf(FdInfo)]) |fd| {
            if (fd.fdtype != prox_fdtype_socket) continue;
            var info: SocketFdInfo = undefined;
            if (proc_pidfdinfo(pid, fd.fd, proc_pidfdsocketinfo, &info, @sizeOf(SocketFdInfo)) != @sizeOf(SocketFdInfo)) continue;
            if (info.isTcp(local, remote)) return @intCast(pid);
        }
    }
    return null;
}

/// The executable behind `pid`, or "" if it is gone.
pub fn exePath(pid: u32, buf: []u8) []const u8 {
    const n = proc_pidpath(@intCast(pid), buf.ptr, @intCast(@min(buf.len, std.math.maxInt(u32))));
    return if (n > 0) buf[0..@intCast(n)] else "";
}

/// `struct proc_fdinfo`.
pub const FdInfo = extern struct { fd: c_int, fdtype: u32 };

/// `struct socket_fdinfo`, read where needed.
const SocketFdInfo = extern struct {
    bytes: [792]u8 align(8),

    // In socket_fdinfo: psi (struct socket_info) at 24; in it, these.
    const psi = 24;
    const kind = psi + 232; // soi_kind
    const in = psi + 240; // soi_proto.pri_in / pri_tcp.tcpsi_ini
    // In struct in_sockinfo.
    const fport = in + 0;
    const lport = in + 4;
    const vflag = in + 24;
    const faddr = in + 32;
    const laddr = in + 48;

    fn word(i: *const SocketFdInfo, at: usize) u32 {
        return std.mem.readInt(u32, i.bytes[at..][0..4], .little);
    }

    /// Whether it is a TCP socket between these ends.
    fn isTcp(i: *const SocketFdInfo, local: net.IpAddress, remote: net.IpAddress) bool {
        if (i.word(kind) != sockinfo_tcp) return false;
        if (!port(i.word(lport), local) or !port(i.word(fport), remote)) return false;
        return i.address(laddr, local) and i.address(faddr, remote);
    }

    /// Ports are kept as an int holding the port in network order.
    fn port(word_: u32, a: net.IpAddress) bool {
        return @as(u16, @truncate(word_)) == std.mem.nativeToBig(u16, a.getPort());
    }

    /// An IPv4 address is the last four bytes of the sixteen.
    fn address(i: *const SocketFdInfo, at: usize, a: net.IpAddress) bool {
        const v = i.bytes[vflag];
        return switch (a) {
            .ip4 => |x| v & ini_ipv4 != 0 and std.mem.eql(u8, i.bytes[at + 12 ..][0..4], &x.bytes),
            .ip6 => |x| v & ini_ipv6 != 0 and std.mem.eql(u8, i.bytes[at..][0..16], &x.bytes),
        };
    }
};

const proc_pidlistfds = 1;
const proc_pidfdsocketinfo = 3;
const prox_fdtype_socket = 2;
const sockinfo_tcp = 2;
const ini_ipv4 = 1;
const ini_ipv6 = 2;

extern "c" fn proc_listallpids(buffer: ?*anyopaque, buffersize: c_int) c_int;
extern "c" fn proc_pidinfo(pid: c_int, flavor: c_int, arg: u64, buffer: ?*anyopaque, buffersize: c_int) c_int;
extern "c" fn proc_pidfdinfo(pid: c_int, fd: c_int, flavor: c_int, buffer: ?*anyopaque, buffersize: c_int) c_int;
extern "c" fn proc_pidpath(pid: c_int, buffer: ?*anyopaque, buffersize: u32) c_int;

test "a TCP socket is told by both its ends" {
    var info: SocketFdInfo = .{ .bytes = @splat(0) };
    std.mem.writeInt(u32, info.bytes[SocketFdInfo.kind..][0..4], sockinfo_tcp, .little);
    std.mem.writeInt(u32, info.bytes[SocketFdInfo.lport..][0..4], std.mem.nativeToBig(u16, 50000), .little);
    std.mem.writeInt(u32, info.bytes[SocketFdInfo.fport..][0..4], std.mem.nativeToBig(u16, 443), .little);
    info.bytes[SocketFdInfo.vflag] = ini_ipv4;
    info.bytes[SocketFdInfo.laddr + 12 ..][0..4].* = .{ 192, 168, 1, 5 };
    info.bytes[SocketFdInfo.faddr + 12 ..][0..4].* = .{ 93, 184, 216, 34 };
    const local: net.IpAddress = .{ .ip4 = .{ .bytes = .{ 192, 168, 1, 5 }, .port = 50000 } };
    const remote: net.IpAddress = .{ .ip4 = .{ .bytes = .{ 93, 184, 216, 34 }, .port = 443 } };
    try std.testing.expect(info.isTcp(local, remote));
    try std.testing.expect(!info.isTcp(remote, local));
    var other = remote;
    other.setPort(80);
    try std.testing.expect(!info.isTcp(local, other));
    info.bytes[SocketFdInfo.vflag] = ini_ipv6;
    try std.testing.expect(!info.isTcp(local, remote));
}

test "the layouts are the SDK's" {
    // From <sys/proc_info.h>: sizeof(struct socket_fdinfo) and
    // sizeof(struct proc_fdinfo), as PROC_PIDFDSOCKETINFO_SIZE and
    // PROC_PIDLISTFD_SIZE.
    try std.testing.expectEqual(792, @sizeOf(SocketFdInfo));
    try std.testing.expectEqual(8, @sizeOf(FdInfo));
}
