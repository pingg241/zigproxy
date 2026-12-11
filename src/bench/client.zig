//! The application in benchmarks: one workload against one destination,
//! then one line of results on stdout (`key=value` pairs, integers, times
//! in nanoseconds). On Linux it first joins a cgroup, which puts it in
//! zigproxy's scope; elsewhere zigproxy picks it by its executable name.
//!
//!   zigproxy-bench-client <cgroup | -> <workload> <dst-ip> <dst-port> <count> <streams> <socks-port | 0>
//!
//! With a SOCKS5 port, TCP workloads reach the destination through that
//! proxy on 127.0.0.1, as a proxy-aware application would.
//!
//! Workloads (what `count` counts):
//!   probe     bytes the destination sends before closing (no count)
//!   upload    bytes sent to a bulk server, split over `streams` connections
//!   download  bytes received from a bulk server, split likewise
//!   connect   connections, one after another, each one byte there and
//!             back, then closed by the server
//!   rr        one-byte round trips on a single connection
//!   hold      connections held open at once; prints "held" once all are
//!             through (or no more get through), then waits for stdin to
//!             close
//!   udp-rr    64-byte datagram round trips, one at a time
//!   udp-flood 1200-byte datagrams, sent as fast as the system takes them
//!
//! Exit status: 0 done, 1 bad usage, 2 setup failed, 3 a transfer failed.

const builtin = @import("builtin");
const std = @import("std");
const linux = std.os.linux;
const ws2 = std.os.windows.ws2_32;
const Io = std.Io;
const net = Io.net;

/// The bulk server's request: an operation and a byte count, then for an
/// upload the bytes. It answers an upload with one byte once all arrived,
/// and a download with the bytes, then closes.
pub const Op = enum(u8) { upload = 'U', download = 'D' };
pub const header_len = 9;

pub const udp_rr_size = 64;
pub const udp_flood_size = 1200;

const Workload = enum { probe, upload, download, connect, rr, hold, @"udp-rr", @"udp-flood" };

const Args = struct {
    workload: Workload,
    dst: net.IpAddress,
    count: u64,
    streams: u32,
    socks: u16,
};

pub fn main(init: std.process.Init) u8 {
    const io = init.io;
    const argv = init.minimal.args.toSlice(init.arena.allocator()) catch return 2;
    if (argv.len != 8) return 1;
    const args: Args = .{
        .workload = std.meta.stringToEnum(Workload, argv[2]) orelse return 1,
        .dst = net.IpAddress.parse(argv[3], std.fmt.parseInt(u16, argv[4], 10) catch return 1) catch return 1,
        .count = std.fmt.parseInt(u64, argv[5], 10) catch return 1,
        .streams = @max(1, std.fmt.parseInt(u32, argv[6], 10) catch return 1),
        .socks = std.fmt.parseInt(u16, argv[7], 10) catch return 1,
    };
    if (builtin.os.tag == .linux and !std.mem.eql(u8, argv[1], "-")) join(argv[1]) orelse return 2;
    if (builtin.os.tag == .windows) Socket.startup() orelse return 2;

    var out_buf: [256]u8 = undefined;
    var out = Io.File.stdout().writer(io, &out_buf);
    const w = &out.interface;
    const result = switch (args.workload) {
        .probe => probe(w, args),
        .upload, .download => bulk(io, w, args),
        .connect => connect(io, init.gpa, w, args),
        .rr => rr(io, init.gpa, w, args),
        .hold => hold(io, init.gpa, w, args),
        .@"udp-rr" => udpRr(io, init.gpa, w, args),
        .@"udp-flood" => udpFlood(io, w, args),
    };
    result catch |err| {
        std.debug.print("{t}: ", .{args.workload});
        explain(err);
        return switch (err) {
            error.OutOfMemory, error.Setup => 2,
            else => 3,
        };
    };
    w.writeByte('\n') catch {};
    w.flush() catch {};
    return 0;
}

const Error = error{ Setup, Connect, Transfer, OutOfMemory, WriteFailed };

/// Says on stderr what failed, where and why.
fn explain(err: Error) void {
    std.debug.print("{t} during {s}", .{ err, phase });
    if (done) |n| std.debug.print(" of connection {d}", .{n + 1});
    std.debug.print(": ", .{});
    if (last.socks_reply) |code| {
        std.debug.print("the proxy answered {d}\n", .{code});
    } else if (last.closed) {
        std.debug.print("closed by the other end\n", .{});
    } else if (last.os == Socket.timed_out) {
        std.debug.print("timed out\n", .{});
    } else {
        std.debug.print("OS error {d}\n", .{last.os});
    }
}

/// Where the program was and what the last failed socket call saw, for the
/// error report. Shared by the streams without locking: when several fail,
/// any one of them explains the failure.
var phase: []const u8 = "setup";
/// In the connections test, how many had finished.
var done: ?usize = null;
var last: struct { os: u32 = 0, closed: bool = false, socks_reply: ?u8 = null } = .{};

fn nowNs(io: Io) u64 {
    return @intCast(Io.Clock.awake.now(io).toNanoseconds());
}

/// A TCP connection to `a.dst`, through the SOCKS5 proxy if there is one.
fn open(a: Args) Error!Socket {
    const s = Socket.open(a.dst, .stream) orelse return error.Setup;
    errdefer s.close();
    // Nothing here waits for long: silence means something broke.
    if (!s.recvTimeout(if (a.workload == .hold) 5_000 else 30_000)) return error.Setup;
    phase = "connect";
    if (a.socks == 0) {
        if (!s.connect(a.dst)) return error.Connect;
        return s;
    }
    const proxy: net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = a.socks } };
    if (!s.connect(proxy)) return error.Connect;
    // One phase at a time, as a strict server expects.
    phase = "SOCKS5 greeting";
    try s.sendAll(&.{ 5, 1, 0 });
    var reply: [10]u8 = undefined;
    try s.recvExact(reply[0..2]);
    if (reply[0] != 5 or reply[1] != 0) return refused(reply[1]);
    phase = "SOCKS5 connect";
    const d = a.dst.ip4;
    const port = d.port;
    try s.sendAll(&.{ 5, 1, 0, 1, d.bytes[0], d.bytes[1], d.bytes[2], d.bytes[3], @intCast(port >> 8), @truncate(port) });
    try s.recvExact(&reply);
    if (reply[1] != 0) return refused(reply[1]);
    return s;
}

/// A SOCKS5 reply that said no.
fn refused(code: u8) Error {
    last = .{ .socks_reply = code };
    return error.Connect;
}

fn probe(w: *Io.Writer, a: Args) Error!void {
    const s = try open(a);
    defer s.close();
    s.shutdownSend();
    var buf: [64]u8 = undefined;
    var total: usize = 0;
    while (s.recv(&buf)) |n| total += n;
    try w.print("bytes={d}", .{total});
}

fn bulk(io: Io, w: *Io.Writer, a: Args) Error!void {
    const per = a.count / a.streams;
    var futures: [64]Io.Future(Error!void) = undefined;
    const n = @min(a.streams, futures.len);
    const start = nowNs(io);
    var started: usize = 0;
    var failed = false;
    while (started < n) : (started += 1) {
        futures[started] = io.concurrent(transfer, .{ a, per }) catch {
            failed = true;
            break;
        };
    }
    for (futures[0..started]) |*f| f.await(io) catch {
        failed = true;
    };
    const ns = nowNs(io) - start;
    if (failed) return error.Transfer;
    try w.print("ns={d} bytes={d}", .{ ns, per * n });
}

fn transfer(a: Args, bytes: u64) Error!void {
    const s = try open(a);
    defer s.close();
    phase = "transfer";
    var head: [header_len]u8 = undefined;
    head[0] = @backingInt(@as(Op, if (a.workload == .upload) .upload else .download));
    std.mem.writeInt(u64, head[1..9], bytes, .big);
    try s.sendAll(&head);
    var buf: [256 * 1024]u8 = undefined;
    if (a.workload == .upload) {
        @memset(&buf, 0xa5);
        var left = bytes;
        while (left > 0) {
            const k: usize = @intCast(@min(left, buf.len));
            try s.sendAll(buf[0..k]);
            left -= k;
        }
        s.shutdownSend();
        var ack: [1]u8 = undefined;
        try s.recvExact(&ack);
    } else {
        var got: u64 = 0;
        while (s.recv(&buf)) |k| got += k;
        if (got != bytes) return error.Transfer;
    }
}

fn connect(io: Io, gpa: std.mem.Allocator, w: *Io.Writer, a: Args) Error!void {
    const samples = try gpa.alloc(u64, @intCast(a.count));
    defer gpa.free(samples);
    const start = nowNs(io);
    for (samples, 0..) |*sample, i| {
        done = i;
        const t0 = nowNs(io);
        const s = try open(a);
        defer s.close();
        phase = "first byte";
        try s.sendAll("x");
        var b: [1]u8 = undefined;
        try s.recvExact(&b);
        sample.* = nowNs(io) - t0;
        // The server closes first (see the benchmark's `Once`).
        while (s.recv(&b)) |_| {}
    }
    const ns = nowNs(io) - start;
    try w.print("ns={d} ", .{ns});
    try percentiles(w, samples);
}

fn rr(io: Io, gpa: std.mem.Allocator, w: *Io.Writer, a: Args) Error!void {
    const samples = try gpa.alloc(u64, @intCast(a.count));
    defer gpa.free(samples);
    const s = try open(a);
    defer s.close();
    phase = "round trips";
    // The first round trip includes setting the connection up: not counted.
    try s.sendAll("x");
    var b: [1]u8 = undefined;
    try s.recvExact(&b);
    const start = nowNs(io);
    for (samples) |*sample| {
        const t0 = nowNs(io);
        try s.sendAll("x");
        try s.recvExact(&b);
        sample.* = nowNs(io) - t0;
    }
    const ns = nowNs(io) - start;
    try w.print("ns={d} ", .{ns});
    try percentiles(w, samples);
}

fn hold(io: Io, gpa: std.mem.Allocator, w: *Io.Writer, a: Args) Error!void {
    const sockets = try gpa.alloc(Socket, @intCast(a.count));
    defer gpa.free(sockets);
    var opened: usize = 0;
    defer for (sockets[0..opened]) |s| s.close();
    // As many as get through, up to `count`: how many is the result.
    var through: usize = 0;
    while (opened < sockets.len) {
        const s = open(a) catch |err| {
            stopped(through, err);
            break;
        };
        sockets[opened] = s;
        opened += 1;
        phase = "first byte";
        s.sendAll("x") catch |err| {
            stopped(through, err);
            break;
        };
        var b: [1]u8 = undefined;
        s.recvExact(&b) catch |err| {
            stopped(through, err);
            break;
        };
        through += 1;
    }
    var tell = Io.File.stdout().writer(io, &.{});
    tell.interface.writeAll("held\n") catch return error.Transfer;
    var in_buf: [64]u8 = undefined;
    var in = Io.File.stdin().reader(io, &in_buf);
    _ = in.interface.discardRemaining() catch {};
    try w.print("held={d}", .{through});
}

fn stopped(through: usize, err: Error) void {
    std.debug.print("hold: stopped after {d} connections: ", .{through});
    explain(err);
}

fn udpRr(io: Io, gpa: std.mem.Allocator, w: *Io.Writer, a: Args) Error!void {
    const samples = try gpa.alloc(u64, @intCast(a.count));
    defer gpa.free(samples);
    const s = Socket.open(a.dst, .dgram) orelse return error.Setup;
    defer s.close();
    if (!s.recvTimeout(500)) return error.Setup;
    var msg: [udp_rr_size]u8 = @splat(0x5a);
    var buf: [2048]u8 = undefined;
    var answered: usize = 0;
    var lost: u64 = 0;
    // A first exchange opens the flow (and, through a proxy, the
    // association): not counted.
    var tries: u32 = 0;
    while (true) : (tries += 1) {
        if (tries == 10) return error.Transfer;
        if (!s.sendTo(a.dst, &msg)) return error.Transfer;
        if (s.recv(&buf) != null) break;
    }
    const start = nowNs(io);
    for (0..samples.len) |i| {
        std.mem.writeInt(u64, msg[0..8], i, .little);
        const t0 = nowNs(io);
        if (!s.sendTo(a.dst, &msg)) return error.Transfer;
        // Late answers to earlier datagrams are skipped.
        while (true) {
            const n = s.recv(&buf) orelse {
                lost += 1;
                break;
            };
            if (n == msg.len and std.mem.readInt(u64, buf[0..8], .little) == i) {
                samples[answered] = nowNs(io) - t0;
                answered += 1;
                break;
            }
        }
    }
    const ns = nowNs(io) - start;
    try w.print("ns={d} lost={d} ", .{ ns, lost });
    try percentiles(w, samples[0..answered]);
}

fn udpFlood(io: Io, w: *Io.Writer, a: Args) Error!void {
    const s = Socket.open(a.dst, .dgram) orelse return error.Setup;
    defer s.close();
    const msg: [udp_flood_size]u8 = @splat(0x3c);
    var sent: u64 = 0;
    const start = nowNs(io);
    for (0..@intCast(a.count)) |_| {
        if (s.sendTo(a.dst, &msg)) sent += 1;
    }
    const ns = nowNs(io) - start;
    try w.print("ns={d} sent={d}", .{ ns, sent });
}

/// Writes p50, p90, p99 and max of `samples` (sorted in place).
fn percentiles(w: *Io.Writer, samples: []u64) Error!void {
    if (samples.len == 0) return w.writeAll("n=0");
    std.mem.sort(u64, samples, {}, std.sort.asc(u64));
    const at = struct {
        fn f(s: []const u64, q: usize) u64 {
            return s[(s.len - 1) * q / 100];
        }
    }.f;
    try w.print("n={d} p50={d} p90={d} p99={d} max={d}", .{ samples.len, at(samples, 50), at(samples, 90), at(samples, 99), samples[samples.len - 1] });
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

fn ok(rc: usize) ?usize {
    return if (linux.errno(rc) == .SUCCESS) rc else null;
}

/// `ok`, noting the error for the report.
fn sys(rc: usize) ?usize {
    const e = linux.errno(rc);
    if (e == .SUCCESS) return rc;
    last = .{ .os = @backingInt(e) };
    return null;
}

const Kind = enum { stream, dgram };

/// Blocking sockets straight from the system, so that a benchmark measures
/// the path through zigproxy and not this program's I/O machinery.
const Socket = switch (builtin.os.tag) {
    .windows => struct {
        raw: usize,

        const invalid = std.math.maxInt(usize);
        const c = struct {
            extern "ws2_32" fn WSAStartup(version: u16, data: *[512]u8) callconv(.winapi) i32;
            extern "ws2_32" fn socket(af: i32, kind: i32, protocol: i32) callconv(.winapi) usize;
            extern "ws2_32" fn connect(s: usize, addr: *const ws2.sockaddr, len: i32) callconv(.winapi) i32;
            extern "ws2_32" fn send(s: usize, buf: [*]const u8, len: i32, flags: i32) callconv(.winapi) i32;
            extern "ws2_32" fn recv(s: usize, buf: [*]u8, len: i32, flags: i32) callconv(.winapi) i32;
            extern "ws2_32" fn sendto(s: usize, buf: [*]const u8, len: i32, flags: i32, to: *const ws2.sockaddr, tolen: i32) callconv(.winapi) i32;
            extern "ws2_32" fn setsockopt(s: usize, level: i32, name: i32, value: [*]const u8, len: i32) callconv(.winapi) i32;
            extern "ws2_32" fn shutdown(s: usize, how: i32) callconv(.winapi) i32;
            extern "ws2_32" fn closesocket(s: usize) callconv(.winapi) i32;
            extern "ws2_32" fn WSAGetLastError() callconv(.winapi) i32;
        };
        const timed_out = 10060; // WSAETIMEDOUT

        fn failed() void {
            last = .{ .os = @bitCast(c.WSAGetLastError()) };
        }

        fn startup() ?void {
            var data: [512]u8 align(8) = undefined;
            if (c.WSAStartup(0x0202, &data) != 0) return null;
        }
        fn open(dst: net.IpAddress, kind: Kind) ?@This() {
            const af: i32 = if (dst == .ip4) ws2.AF.INET else ws2.AF.INET6;
            const raw = c.socket(af, if (kind == .stream) ws2.SOCK.STREAM else ws2.SOCK.DGRAM, 0);
            if (raw == invalid) {
                failed();
                return null;
            }
            return .{ .raw = raw };
        }
        fn close(s: @This()) void {
            _ = c.closesocket(s.raw);
        }
        fn connect(s: @This(), a: net.IpAddress) bool {
            const sa: SockAddr(ws2) = .of(a);
            if (c.connect(s.raw, sa.ptr(), @intCast(sa.len)) == 0) return true;
            failed();
            return false;
        }
        fn send(s: @This(), msg: []const u8) ?usize {
            const n = c.send(s.raw, msg.ptr, @intCast(@min(msg.len, 1 << 30)), 0);
            if (n > 0) return @intCast(n);
            failed();
            return null;
        }
        fn sendTo(s: @This(), a: net.IpAddress, msg: []const u8) bool {
            const sa: SockAddr(ws2) = .of(a);
            return c.sendto(s.raw, msg.ptr, @intCast(msg.len), 0, sa.ptr(), @intCast(sa.len)) == msg.len;
        }
        fn recv(s: @This(), buf: []u8) ?usize {
            const n = c.recv(s.raw, buf.ptr, @intCast(@min(buf.len, 1 << 30)), 0);
            if (n > 0) return @intCast(n);
            if (n == 0) last = .{ .closed = true } else failed();
            return null;
        }
        fn recvTimeout(s: @This(), ms: u32) bool {
            const SOL_SOCKET = 0xffff;
            const SO_RCVTIMEO = 0x1006;
            return c.setsockopt(s.raw, SOL_SOCKET, SO_RCVTIMEO, @ptrCast(&ms), @sizeOf(u32)) == 0;
        }
        fn shutdownSend(s: @This()) void {
            _ = c.shutdown(s.raw, 1); // SD_SEND
        }
        pub const sendAll = Common(@This()).sendAll;
        pub const recvExact = Common(@This()).recvExact;
    },
    else => struct {
        fd: linux.fd_t,

        const timed_out = @backingInt(linux.E.AGAIN);

        fn startup() ?void {}
        fn open(dst: net.IpAddress, kind: Kind) ?@This() {
            const af: u32 = if (dst == .ip4) linux.AF.INET else linux.AF.INET6;
            const t: u32 = if (kind == .stream) linux.SOCK.STREAM else linux.SOCK.DGRAM;
            const fd = sys(linux.socket(af, t | linux.SOCK.CLOEXEC, 0)) orelse return null;
            return .{ .fd = @intCast(fd) };
        }
        fn close(s: @This()) void {
            _ = linux.close(s.fd);
        }
        fn connect(s: @This(), a: net.IpAddress) bool {
            const sa: SockAddr(linux) = .of(a);
            return sys(linux.connect(s.fd, sa.ptr(), sa.len)) != null;
        }
        fn send(s: @This(), msg: []const u8) ?usize {
            const n = sys(linux.sendto(s.fd, msg.ptr, msg.len, linux.MSG.NOSIGNAL, null, 0)) orelse return null;
            return if (n > 0) n else null;
        }
        fn sendTo(s: @This(), a: net.IpAddress, msg: []const u8) bool {
            const sa: SockAddr(linux) = .of(a);
            return ok(linux.sendto(s.fd, msg.ptr, msg.len, 0, sa.ptr(), sa.len)) == msg.len;
        }
        fn recv(s: @This(), buf: []u8) ?usize {
            const n = sys(linux.recvfrom(s.fd, buf.ptr, buf.len, 0, null, null)) orelse return null;
            if (n > 0) return n;
            last = .{ .closed = true };
            return null;
        }
        fn recvTimeout(s: @This(), ms: u32) bool {
            // SOL_SOCKET and SO_RCVTIMEO as on x86_64 and aarch64.
            const Timeval = extern struct { sec: i64, usec: i64 };
            const tv: Timeval = .{ .sec = ms / 1000, .usec = (ms % 1000) * 1000 };
            return ok(linux.setsockopt(s.fd, 1, 20, @ptrCast(&tv), @sizeOf(Timeval))) != null;
        }
        fn shutdownSend(s: @This()) void {
            _ = linux.shutdown(s.fd, linux.SHUT.WR);
        }
        pub const sendAll = Common(@This()).sendAll;
        pub const recvExact = Common(@This()).recvExact;
    },
};

fn Common(comptime S: type) type {
    return struct {
        fn sendAll(s: S, bytes: []const u8) error{Transfer}!void {
            var rest = bytes;
            while (rest.len > 0) rest = rest[s.send(rest) orelse return error.Transfer ..];
        }
        fn recvExact(s: S, buf: []u8) error{Transfer}!void {
            var got: usize = 0;
            while (got < buf.len) got += s.recv(buf[got..]) orelse return error.Transfer;
        }
    };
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
