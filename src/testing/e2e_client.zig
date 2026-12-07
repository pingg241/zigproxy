//! The application in end-to-end tests. It connects (on Linux from a
//! cgroup it joins first, and optionally from a chosen local address and
//! port), sends one message, half-closes, and prints everything it
//! receives until the other side closes.
//!
//!   e2e-client <cgroup-dir | -> <dst-ip> <dst-port> <message> [<src-ip> <src-port>]
//!
//! Exit status: 0 done, 1 bad usage, 2 setup failed, 3 connect failed.

const builtin = @import("builtin");
const std = @import("std");
const linux = std.os.linux;
const Io = std.Io;
const net = Io.net;

pub fn main(init: std.process.Init) u8 {
    const args = init.minimal.args.toSlice(init.arena.allocator()) catch return 2;
    if (args.len != 5 and args.len != 7) return 1;
    const dst = parse(args[2], args[3]) orelse return 1;
    const msg = args[4];
    if (builtin.os.tag != .linux) {
        if (args.len == 7) return 1;
        return talk(init.io, dst, msg);
    }
    const src = if (args.len == 7) parse(args[5], args[6]) orelse return 1 else null;
    if (!std.mem.eql(u8, args[1], "-")) join(args[1]) orelse return 2;
    if (src == null) return talk(init.io, dst, msg);
    return talkFrom(src.?, dst, msg);
}

/// Connects, sends, half-closes and prints the answer, portably.
fn talk(io: Io, dst: net.IpAddress, msg: []const u8) u8 {
    const stream = dst.connect(io, .{ .mode = .stream }) catch return 3;
    defer stream.close(io);
    var writer = stream.writer(io, &.{});
    // Refused after connecting (blocked): print nothing.
    writer.interface.writeAll(msg) catch return 0;
    stream.shutdown(io, .send) catch return 0;
    var buf: [4096]u8 = undefined;
    var reader = stream.reader(io, &buf);
    var out_buf: [4096]u8 = undefined;
    var out = Io.File.stdout().writer(io, &out_buf);
    _ = reader.interface.streamRemaining(&out.interface) catch {};
    out.interface.flush() catch {};
    return 0;
}

/// Linux: interception applies to this process from its next connect on.
fn join(cgroup: []const u8) ?void {
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const procs = std.fmt.bufPrintSentinel(&path_buf, "{s}/cgroup.procs", .{cgroup}, 0) catch return null;
    var pid_buf: [16]u8 = undefined;
    const pid = std.fmt.bufPrint(&pid_buf, "{d}", .{linux.getpid()}) catch unreachable;
    const cg = sys(linux.open(procs, .{ .ACCMODE = .WRONLY, .CLOEXEC = true }, 0)) orelse return null;
    defer _ = linux.close(@intCast(cg));
    if (sys(linux.write(@intCast(cg), pid.ptr, pid.len)) == null) return null;
}

/// As `talk`, from a chosen local address (std.Io cannot bind before connecting).
fn talkFrom(src: net.IpAddress, dst: net.IpAddress, msg: []const u8) u8 {
    const family: u32 = if (dst == .ip4) linux.AF.INET else linux.AF.INET6;
    const fd: linux.fd_t = @intCast(sys(linux.socket(family, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0)) orelse return 2);
    defer _ = linux.close(fd);
    const from: SockAddr = .of(src);
    if (sys(linux.bind(fd, from.ptr(), from.len)) == null) return 2;
    const to: SockAddr = .of(dst);
    if (sys(linux.connect(fd, to.ptr(), to.len)) == null) return 3;
    // Refused after connecting (blocked): print nothing.
    if (sys(linux.sendto(fd, msg.ptr, msg.len, linux.MSG.NOSIGNAL, null, 0)) == null) return 0;
    _ = linux.shutdown(fd, linux.SHUT.WR);
    var buf: [4096]u8 = undefined;
    while (sys(linux.read(fd, &buf, buf.len))) |n| {
        if (n == 0) break;
        _ = linux.write(1, &buf, n);
    }
    return 0;
}

fn parse(ip: []const u8, port: []const u8) ?net.IpAddress {
    return net.IpAddress.parse(ip, std.fmt.parseInt(u16, port, 10) catch return null) catch null;
}

fn sys(rc: usize) ?usize {
    return if (linux.errno(rc) == .SUCCESS) rc else null;
}

const SockAddr = struct {
    storage: extern union { in: linux.sockaddr.in, in6: linux.sockaddr.in6 },
    len: linux.socklen_t,

    fn of(a: net.IpAddress) SockAddr {
        return switch (a) {
            .ip4 => |v| .{
                .storage = .{ .in = .{ .port = std.mem.nativeToBig(u16, v.port), .addr = @bitCast(v.bytes) } },
                .len = @sizeOf(linux.sockaddr.in),
            },
            .ip6 => |v| .{
                .storage = .{ .in6 = .{ .port = std.mem.nativeToBig(u16, v.port), .flowinfo = 0, .addr = v.bytes, .scope_id = 0 } },
                .len = @sizeOf(linux.sockaddr.in6),
            },
        };
    }

    fn ptr(s: *const SockAddr) *const linux.sockaddr {
        return @ptrCast(&s.storage);
    }
};
