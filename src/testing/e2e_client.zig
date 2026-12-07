//! The application in Linux end-to-end tests. It joins a cgroup, so its
//! connections are intercepted, then connects, optionally from a chosen
//! local address and port, sends one message, half-closes, and prints
//! everything it receives until the other side closes.
//!
//!   e2e-client <cgroup-dir> <dst-ip> <dst-port> <message> [<src-ip> <src-port>]
//!
//! Exit status: 0 done, 1 bad usage, 2 setup failed, 3 connect failed.

const std = @import("std");
const linux = std.os.linux;
const net = std.Io.net;

pub fn main(init: std.process.Init) u8 {
    const args = init.minimal.args.toSlice(init.arena.allocator()) catch return 2;
    if (args.len != 5 and args.len != 7) return 1;
    const dst = parse(args[2], args[3]) orelse return 1;
    const src = if (args.len == 7) parse(args[5], args[6]) orelse return 1 else null;

    // Join the cgroup first: interception applies from the next connect on.
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const procs = std.fmt.bufPrintSentinel(&path_buf, "{s}/cgroup.procs", .{args[1]}, 0) catch return 1;
    var pid_buf: [16]u8 = undefined;
    const pid = std.fmt.bufPrint(&pid_buf, "{d}", .{linux.getpid()}) catch unreachable;
    const cg = sys(linux.open(procs, .{ .ACCMODE = .WRONLY, .CLOEXEC = true }, 0)) orelse return 2;
    if (sys(linux.write(@intCast(cg), pid.ptr, pid.len)) == null) return 2;
    _ = linux.close(@intCast(cg));

    const family: u32 = if (dst == .ip4) linux.AF.INET else linux.AF.INET6;
    const fd: linux.fd_t = @intCast(sys(linux.socket(family, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0)) orelse return 2);
    if (src) |s| {
        const sa: SockAddr = .of(s);
        if (sys(linux.bind(fd, sa.ptr(), sa.len)) == null) return 2;
    }
    const sa: SockAddr = .of(dst);
    if (sys(linux.connect(fd, sa.ptr(), sa.len)) == null) return 3;

    const msg = args[4];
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
