//! The application in end-to-end tests. It connects (on Linux from a
//! cgroup it joins first, and optionally from a chosen local address and
//! port), sends one message, half-closes, and prints everything it
//! receives until the other side closes. With `udp` first, it sends the
//! message as one datagram instead and prints the first answer, or nothing
//! if none comes within a few seconds.
//!
//!   e2e-client [udp] <cgroup-dir | -> <dst-ip> <dst-port> <message> [<src-ip> <src-port>]
//!
//! The cgroup is ignored off Linux, and a source address with `udp`.
//! Exit status: 0 done, 1 bad usage, 2 setup failed, 3 connect failed.

const builtin = @import("builtin");
const std = @import("std");
const linux = std.os.linux;
const ws2 = std.os.windows.ws2_32;
const Io = std.Io;
const net = Io.net;

pub fn main(init: std.process.Init) u8 {
    const io = init.io;
    const all = init.minimal.args.toSlice(init.arena.allocator()) catch return 2;
    const udp = all.len > 1 and std.mem.eql(u8, all[1], "udp");
    const args = if (udp) all[1..] else all;
    if (args.len != 5 and args.len != 7) return 1;
    const dst = parse(args[2], args[3]) orelse return 1;
    const msg = args[4];
    if (builtin.os.tag == .linux and !std.mem.eql(u8, args[1], "-")) join(args[1]) orelse return 2;
    if (udp) return exchange(io, dst, msg);
    if (args.len == 5) return talk(io, dst, msg);
    return talkFrom(io, parse(args[5], args[6]) orelse return 1, dst, msg);
}

/// Connects, sends, half-closes and prints the answer.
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

/// Sends one datagram and prints the first answer. Nothing within a few
/// seconds means none is coming (blocked), so it prints nothing.
fn exchange(io: Io, dst: net.IpAddress, msg: []const u8) u8 {
    const any: net.IpAddress = switch (dst) {
        .ip4 => .{ .ip4 = .unspecified(0) },
        .ip6 => .{ .ip6 = .unspecified(0) },
    };
    const socket = any.bind(io, .{ .mode = .dgram }) catch return 2;
    defer socket.close(io);
    socket.send(io, &dst, msg) catch return 3;

    var buf: [2048]u8 = undefined;
    const Wait = union(enum) { reply: net.Socket.ReceiveError!net.IncomingMessage, timeout: Io.Cancelable!void };
    var slots: [2]Wait = undefined;
    var race: Io.Select(Wait) = .init(io, &slots);
    defer while (race.cancel()) |_| {};
    race.concurrent(.reply, net.Socket.receive, .{ &socket, io, &buf }) catch return 2;
    race.concurrent(.timeout, Io.sleep, .{ io, .fromSeconds(3), .awake }) catch return 2;
    const reply = switch (race.await() catch return 2) {
        .reply => |r| r catch return 0,
        .timeout => return 0,
    };
    var out = Io.File.stdout().writer(io, &.{});
    out.interface.writeAll(reply.data) catch {};
    return 0;
}

/// As `talk`, from a chosen local address: std.Io cannot bind before
/// connecting, so this goes to the system's sockets directly.
fn talkFrom(io: Io, src: net.IpAddress, dst: net.IpAddress, msg: []const u8) u8 {
    const s = Socket.open(dst) orelse return 2;
    defer s.close();
    if (!s.bind(src)) return 2;
    if (!s.connect(dst)) return 3;
    // Refused after connecting (blocked): print nothing.
    if (!s.send(msg)) return 0;
    s.shutdownSend();
    var out_buf: [4096]u8 = undefined;
    var out = Io.File.stdout().writer(io, &out_buf);
    var buf: [4096]u8 = undefined;
    while (s.recv(&buf)) |n| out.interface.writeAll(buf[0..n]) catch break;
    out.interface.flush() catch {};
    return 0;
}

/// Linux: interception applies to this process from its next connect on.
fn join(cgroup: []const u8) ?void {
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const procs = std.fmt.bufPrintSentinel(&path_buf, "{s}/cgroup.procs", .{cgroup}, 0) catch return null;
    var pid_buf: [16]u8 = undefined;
    const pid = std.fmt.bufPrint(&pid_buf, "{d}", .{linux.getpid()}) catch unreachable;
    const cg = ok(linux.open(procs, .{ .ACCMODE = .WRONLY, .CLOEXEC = true }, 0)) orelse return null;
    defer _ = linux.close(@intCast(cg));
    if (ok(linux.write(@intCast(cg), pid.ptr, pid.len)) == null) return null;
}

fn parse(ip: []const u8, port: []const u8) ?net.IpAddress {
    return net.IpAddress.parse(ip, std.fmt.parseInt(u16, port, 10) catch return null) catch null;
}

/// A blocking TCP socket, just enough for `talkFrom`.
const Socket = switch (builtin.os.tag) {
    .windows => struct {
        raw: usize,

        const invalid = std.math.maxInt(usize);
        const c = struct {
            extern "ws2_32" fn WSAStartup(version: u16, data: *[512]u8) callconv(.winapi) i32;
            extern "ws2_32" fn socket(af: i32, kind: i32, protocol: i32) callconv(.winapi) usize;
            extern "ws2_32" fn bind(s: usize, addr: *const ws2.sockaddr, len: i32) callconv(.winapi) i32;
            extern "ws2_32" fn connect(s: usize, addr: *const ws2.sockaddr, len: i32) callconv(.winapi) i32;
            extern "ws2_32" fn send(s: usize, buf: [*]const u8, len: i32, flags: i32) callconv(.winapi) i32;
            extern "ws2_32" fn recv(s: usize, buf: [*]u8, len: i32, flags: i32) callconv(.winapi) i32;
            extern "ws2_32" fn shutdown(s: usize, how: i32) callconv(.winapi) i32;
            extern "ws2_32" fn closesocket(s: usize) callconv(.winapi) i32;
        };

        fn open(dst: net.IpAddress) ?@This() {
            var data: [512]u8 align(8) = undefined;
            if (c.WSAStartup(0x0202, &data) != 0) return null;
            const af: i32 = if (dst == .ip4) ws2.AF.INET else ws2.AF.INET6;
            const raw = c.socket(af, ws2.SOCK.STREAM, 0);
            return if (raw == invalid) null else .{ .raw = raw };
        }
        fn close(s: @This()) void {
            _ = c.closesocket(s.raw);
        }
        fn bind(s: @This(), a: net.IpAddress) bool {
            const sa: SockAddr(ws2) = .of(a);
            return c.bind(s.raw, sa.ptr(), @intCast(sa.len)) == 0;
        }
        fn connect(s: @This(), a: net.IpAddress) bool {
            const sa: SockAddr(ws2) = .of(a);
            return c.connect(s.raw, sa.ptr(), @intCast(sa.len)) == 0;
        }
        fn send(s: @This(), msg: []const u8) bool {
            return c.send(s.raw, msg.ptr, @intCast(msg.len), 0) == msg.len;
        }
        fn shutdownSend(s: @This()) void {
            _ = c.shutdown(s.raw, 1); // SD_SEND
        }
        fn recv(s: @This(), buf: []u8) ?usize {
            const n = c.recv(s.raw, buf.ptr, @intCast(buf.len), 0);
            return if (n > 0) @intCast(n) else null;
        }
    },
    else => struct {
        fd: linux.fd_t,

        fn open(dst: net.IpAddress) ?@This() {
            const af: u32 = if (dst == .ip4) linux.AF.INET else linux.AF.INET6;
            const fd = ok(linux.socket(af, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0)) orelse return null;
            return .{ .fd = @intCast(fd) };
        }
        fn close(s: @This()) void {
            _ = linux.close(s.fd);
        }
        fn bind(s: @This(), a: net.IpAddress) bool {
            const sa: SockAddr(linux) = .of(a);
            return ok(linux.bind(s.fd, sa.ptr(), sa.len)) != null;
        }
        fn connect(s: @This(), a: net.IpAddress) bool {
            const sa: SockAddr(linux) = .of(a);
            return ok(linux.connect(s.fd, sa.ptr(), sa.len)) != null;
        }
        fn send(s: @This(), msg: []const u8) bool {
            return ok(linux.sendto(s.fd, msg.ptr, msg.len, linux.MSG.NOSIGNAL, null, 0)) == msg.len;
        }
        fn shutdownSend(s: @This()) void {
            _ = linux.shutdown(s.fd, linux.SHUT.WR);
        }
        fn recv(s: @This(), buf: []u8) ?usize {
            const n = ok(linux.read(s.fd, buf.ptr, buf.len)) orelse return null;
            return if (n > 0) n else null;
        }
    },
};

fn ok(rc: usize) ?usize {
    return if (linux.errno(rc) == .SUCCESS) rc else null;
}

/// A socket address in the layout of `os` (std.os.linux or ws2_32), which
/// both define `sockaddr`, `sockaddr.in` and `sockaddr.in6` alike.
fn SockAddr(comptime os: type) type {
    return struct {
        storage: extern union { in: os.sockaddr.in, in6: os.sockaddr.in6 },
        len: u32,

        fn of(a: net.IpAddress) @This() {
            return switch (a) {
                .ip4 => |v| .{
                    .storage = .{ .in = .{ .port = std.mem.nativeToBig(u16, v.port), .addr = @bitCast(v.bytes) } },
                    .len = @sizeOf(os.sockaddr.in),
                },
                .ip6 => |v| .{
                    .storage = .{ .in6 = .{ .port = std.mem.nativeToBig(u16, v.port), .flowinfo = 0, .addr = v.bytes, .scope_id = 0 } },
                    .len = @sizeOf(os.sockaddr.in6),
                },
            };
        }

        fn ptr(s: *const @This()) *const os.sockaddr {
            return @ptrCast(&s.storage);
        }
    };
}
