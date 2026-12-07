//! Linux interception: eBPF programs on a cgroup v2 point every TCP connect
//! made inside it at the relay, and tell the relay where it was going. UDP
//! is sent to a loopback address standing for its flow, at a socket of
//! this interceptor's, which hands it to the UDP relay and answers from the
//! same address (see programs.zig).

const Interceptor = @This();

const std = @import("std");
const Io = std.Io;
const net = Io.net;
const linux = std.os.linux;
const AttachType = linux.BPF.AttachType;
const engine = @import("engine");
const Endpoint = @import("core").ip.Endpoint;
const ebpf = @import("ebpf.zig");
const programs = @import("programs.zig");
const dns_sniffer = @import("dns_sniffer.zig");
const Options = @import("../root.zig").Options;

const log = std.log.scoped(.linux);

/// The programs point connections at the relay's loopback address.
pub const relay_bind: engine.Relay.Bind = .loopback;

maps: std.enums.EnumArray(Map, linux.fd_t) = .initFill(-1),
links: std.enums.EnumArray(Hook, linux.fd_t) = .initFill(-1),
/// Where flows' datagrams arrive, on every address (they come to 127.x.y.z).
udp: ?net.Socket = null,

const Map = enum {
    pending,
    origins,
    flows,
    settings,

    /// Pending entries live only between connect() and the SYN; origins
    /// until the relay accepts. LRU maps make a burst of abandoned ones
    /// harmless.
    fn create(m: Map) ebpf.Error!linux.fd_t {
        const entries = 16384;
        return switch (m) {
            .pending => ebpf.createMap(.lru_hash, u64, programs.Origin, entries),
            .origins => ebpf.createMap(.lru_hash, programs.Key, programs.Origin, entries),
            .flows => ebpf.createMap(.lru_hash, programs.FlowAddress, programs.Flow, 2 * entries),
            .settings => ebpf.createMap(.array, u32, programs.Settings, 1),
        };
    }
};

const Hook = enum {
    connect4,
    connect6,
    sockops,
    sendmsg4,
    sendmsg6,
    recvmsg4,
    recvmsg6,
    getpeername4,
    getpeername6,

    fn attachType(h: Hook) AttachType {
        return switch (h) {
            .connect4 => .cgroup_inet4_connect,
            .connect6 => .cgroup_inet6_connect,
            .sockops => .cgroup_sock_ops,
            .sendmsg4 => .cgroup_udp4_sendmsg,
            .sendmsg6 => .cgroup_udp6_sendmsg,
            .recvmsg4 => .cgroup_udp4_recvmsg,
            .recvmsg6 => .cgroup_udp6_recvmsg,
            .getpeername4 => .cgroup_inet4_getpeername,
            .getpeername6 => .cgroup_inet6_getpeername,
        };
    }

    /// The program's name in programs.zig.
    fn program(comptime h: Hook) []const u8 {
        return switch (h) {
            .recvmsg4, .getpeername4 => "reply4",
            .recvmsg6, .getpeername6 => "reply6",
            else => @tagName(h),
        };
    }
};

pub const InitError = ebpf.Error || net.IpAddress.BindError || error{ NoCgroup2, CgroupUnavailable };

pub fn init(io: Io, options: Options) InitError!Interceptor {
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const path = options.scope orelse try cgroup2Root(io, &path_buf);
    const cgroup = openDir(path) orelse {
        log.err("cannot open cgroup {s}", .{path});
        return error.CgroupUnavailable;
    };
    defer _ = linux.close(cgroup);

    var self: Interceptor = .{};
    errdefer self.deinit(io);
    try self.createMaps();
    try self.setLoopback(options.loopback);
    const udp = try openFlows(io);
    self.udp = udp;
    const values = self.slotValues(options.relay_port, options.relay_v6, udp.address.getPort());
    for (std.enums.values(Hook)) |hook| {
        const prog = try load(hook, values);
        defer _ = linux.close(prog);
        self.links.set(hook, try ebpf.attach(prog, cgroup, hook.attachType()));
    }
    log.info("intercepting TCP and UDP in cgroup {s}", .{path});
    return self;
}

/// Detaches the programs and frees the maps; safe on a partly built one.
pub fn deinit(self: *Interceptor, io: Io) void {
    for (self.links.values ++ self.maps.values) |fd| if (fd >= 0) {
        _ = linux.close(fd);
    };
    if (self.udp) |s| s.close(io);
    self.* = .{};
}

/// Starts or stops redirecting loopback destinations. One map write, read
/// by both programs: it takes effect for both or for neither.
pub fn setLoopback(self: *Interceptor, on: bool) ebpf.Error!void {
    const settings: programs.Settings = .{ .loopback = @intFromBool(on) };
    try ebpf.update(self.maps.get(.settings), &@as(u32, 0), &settings);
}

fn createMaps(self: *Interceptor) ebpf.Error!void {
    for (std.enums.values(Map)) |m| self.maps.set(m, try m.create());
}

fn slotValues(self: *const Interceptor, relay_port: u16, relay_v6: bool, udp_port: u16) programs.Values {
    const maps: programs.Maps = .{
        .pending = self.maps.get(.pending),
        .origins = self.maps.get(.origins),
        .flows = self.maps.get(.flows),
        .settings = self.maps.get(.settings),
    };
    return programs.values(maps, relay_port, relay_v6, udp_port);
}

fn load(hook: Hook, values: programs.Values) ebpf.Error!linux.fd_t {
    var verifier_log: [8192]u8 = undefined;
    const prog_type: linux.BPF.ProgType = if (hook == .sockops) .sock_ops else .cgroup_sock_addr;
    const loaded = switch (hook) {
        inline else => |h| load: {
            const insns = @field(programs, h.program()).link(values);
            break :load ebpf.load(prog_type, h.attachType(), &insns, &verifier_log);
        },
    };
    return loaded catch |err| {
        log.err("{t} rejected: {s}", .{ hook, std.mem.sliceTo(&verifier_log, 0) });
        return err;
    };
}

/// A reply goes back from the flow's address.
pub const UdpRoute = programs.FlowAddress;
pub const UdpRelay = engine.UdpRelay(UdpRoute);

/// Any address, so that every 127.x.y.z reaches it; the kernel reports
/// which one each datagram came to, and one that came to anything but a
/// live flow's address is dropped (`carry`).
fn openFlows(io: Io) net.IpAddress.BindError!net.Socket {
    const any: net.IpAddress = .{ .ip4 = .unspecified(0) };
    const s = try any.bind(io, .{ .mode = .dgram });
    if (linux.errno(linux.setsockopt(s.handle, linux.IPPROTO.IP, linux.IP.PKTINFO, std.mem.asBytes(&@as(i32, 1)), @sizeOf(i32))) != .SUCCESS) {
        s.close(io);
        return error.Unexpected;
    }
    return s;
}

pub const RunError = error{InterceptionFailed} || Io.Cancelable;

/// Carries flows' datagrams to `datagrams` and learns host names from DNS
/// answers until canceled (the rest of interception runs in the kernel).
/// Fails if datagrams can no longer be received: flows would then go
/// nowhere, so the caller must not go on as if they were carried.
pub fn run(self: *Interceptor, io: Io, e: *engine.Engine, datagrams: *UdpRelay) RunError!void {
    var sniffing: Io.Group = .init;
    defer sniffing.cancel(io);
    sniffing.concurrent(io, learnNames, .{ io, e }) catch log.warn("not learning host names from DNS: too busy", .{});
    return self.carry(io, datagrams);
}

/// Without the right to sniff (CAP_NET_RAW), names are not learned: rules
/// by name never match and proxies are given addresses.
fn learnNames(io: Io, e: *engine.Engine) Io.Cancelable!void {
    const socket = dns_sniffer.open() catch |err| return log.warn("not learning host names from DNS: {t}", .{err});
    defer socket.close(io);
    return dns_sniffer.run(io, socket, e, engine.Engine.observeDns);
}

fn carry(self: *Interceptor, io: Io, datagrams: *UdpRelay) RunError!void {
    const socket = self.udp.?;
    const buf = std.heap.page_allocator.create([engine.max_datagram]u8) catch {
        log.err("cannot carry UDP: out of memory", .{});
        return error.InterceptionFailed;
    };
    defer std.heap.page_allocator.destroy(buf);
    var exe: Exe = .{};
    while (true) {
        var control: [64]u8 align(@alignOf(linux.cmsghdr)) = undefined;
        var msg: net.IncomingMessage = .init;
        msg.control = &control;
        const err, _ = socket.receiveManyTimeout(io, (&msg)[0..1], buf, .{}, .none);
        if (err) |e| switch (e) {
            error.Canceled => return error.Canceled,
            error.PortUnreachable, error.ConnectionResetByPeer, error.MessageOversize => continue,
            else => {
                log.err("cannot carry UDP: {t}", .{e});
                return error.InterceptionFailed;
            },
        };
        const fa = flowAddress(msg.control) orelse continue;
        var flow: programs.Flow = undefined;
        if (!ebpf.lookup(self.maps.get(.flows), &fa, &flow)) continue; // not a flow, or forgotten
        const o = flow.origin;
        datagrams.forward(io, msg.from, .{
            .dst = std.mem.readInt(u128, &o.addr, .big),
            .port = std.mem.bigToNative(u16, o.port),
            .pid = o.pid,
            .holder = flow.socket,
            .exe = exe.of(io, o.pid),
        }, fa, msg.data);
    }
}

/// The last sender's executable, so that a busy flow does not read /proc
/// for every datagram.
const Exe = struct {
    pid: u32 = 0,
    buf: [std.fs.max_path_bytes]u8 = undefined,
    len: usize = 0,

    fn of(x: *Exe, io: Io, pid: u32) []const u8 {
        if (pid != x.pid) {
            x.len = exePath(io, pid, &x.buf).len;
            x.pid = pid;
        }
        return x.buf[0..x.len];
    }
};

/// The address a datagram came to, from its IP_PKTINFO.
fn flowAddress(control: []const u8) ?programs.FlowAddress {
    var at: usize = 0;
    while (at + @sizeOf(linux.cmsghdr) <= control.len) {
        const h = std.mem.bytesToValue(linux.cmsghdr, control[at..][0..@sizeOf(linux.cmsghdr)]);
        if (h.len < @sizeOf(linux.cmsghdr) or at + h.len > control.len) return null;
        if (h.level == linux.IPPROTO.IP and h.type == linux.IP.PKTINFO and h.len >= @sizeOf(linux.cmsghdr) + @sizeOf(linux.in_pktinfo)) {
            const info = std.mem.bytesToValue(linux.in_pktinfo, control[at + @sizeOf(linux.cmsghdr) ..][0..@sizeOf(linux.in_pktinfo)]);
            return info.addr;
        }
        at += std.mem.alignForward(usize, h.len, @alignOf(linux.cmsghdr));
    }
    return null;
}

pub fn replies(self: *Interceptor) UdpRelay.Replies {
    return .{ .ptr = self, .sendFn = deliver };
}

/// Answers from the flow's address, which the application's socket shows
/// as the destination (programs.reply).
fn deliver(ptr: *anyopaque, io: Io, route: UdpRoute, app: net.IpAddress, _: net.IpAddress, payload: []const u8) void {
    const self: *Interceptor = @ptrCast(@alignCast(ptr));
    const Control = extern struct { h: linux.cmsghdr, info: linux.in_pktinfo };
    const control: Control = .{
        // CMSG_LEN, not the padded size: the kernel wants it exact.
        .h = .{ .len = @offsetOf(Control, "info") + @sizeOf(linux.in_pktinfo), .level = linux.IPPROTO.IP, .type = linux.IP.PKTINFO },
        .info = .{ .ifindex = 0, .spec_dst = route, .addr = 0 },
    };
    var msg: net.OutgoingMessage = .{ .address = &app, .data_ptr = payload.ptr, .data_len = payload.len, .control = std.mem.asBytes(&control) };
    self.udp.?.sendMany(io, (&msg)[0..1], .{}) catch |err| log.debug("a reply to {f} was lost: {t}", .{ app, err });
}

/// The relay's view: where did the connection from `peer` mean to go?
pub fn origins(self: *Interceptor) engine.Relay.Origins {
    return .{ .ptr = self, .lookupFn = lookup };
}

fn lookup(ptr: *anyopaque, io: Io, peer: net.IpAddress, exe_buf: []u8) ?engine.Relay.Origin {
    const self: *Interceptor = @ptrCast(@alignCast(ptr));
    const e: Endpoint = .of(peer);
    const key: programs.Key = .{ .addr = e.addr, .port = e.port };
    var o: programs.Origin = undefined;
    const map = self.maps.get(.origins);
    if (!ebpf.lookup(map, &key, &o)) return null;
    ebpf.delete(map, &key);
    return .{
        .dst = std.mem.readInt(u128, &o.addr, .big),
        .port = std.mem.bigToNative(u16, o.port),
        .pid = o.pid,
        .exe = exePath(io, o.pid, exe_buf),
    };
}

/// The executable behind `pid`, or "" if it already exited.
fn exePath(io: Io, pid: u32, buf: []u8) []const u8 {
    var path_buf: [32]u8 = undefined;
    const path = std.fmt.bufPrint(&path_buf, "/proc/{d}/exe", .{pid}) catch unreachable;
    const n = Io.Dir.readLinkAbsolute(io, path, buf) catch return "";
    return buf[0..n];
}

/// Where cgroup v2 is mounted ("/sys/fs/cgroup", or ".../unified" on hybrid
/// systems), from /proc/self/mountinfo.
pub fn cgroup2Root(io: Io, buf: []u8) error{NoCgroup2}![]const u8 {
    var info_buf: [64 * 1024]u8 = undefined;
    const info = Io.Dir.cwd().readFile(io, "/proc/self/mountinfo", &info_buf) catch return error.NoCgroup2;
    return mountPoint(info, "cgroup2", buf) orelse error.NoCgroup2;
}

/// The mount point of the first `fstype` mount in a mountinfo text.
fn mountPoint(mountinfo: []const u8, fstype: []const u8, buf: []u8) ?[]const u8 {
    var lines = std.mem.tokenizeScalar(u8, mountinfo, '\n');
    while (lines.next()) |line| {
        // "36 25 0:31 / /sys/fs/cgroup rw,... - cgroup2 cgroup2 rw"
        const sep = std.mem.indexOf(u8, line, " - ") orelse continue;
        var after = std.mem.tokenizeScalar(u8, line[sep + 3 ..], ' ');
        if (!std.mem.eql(u8, after.next() orelse "", fstype)) continue;
        var fields = std.mem.tokenizeScalar(u8, line[0..sep], ' ');
        for (0..4) |_| _ = fields.next();
        const point = fields.next() orelse continue;
        if (point.len > buf.len) continue;
        @memcpy(buf[0..point.len], point);
        return buf[0..point.len];
    }
    return null;
}

fn openDir(path: []const u8) ?linux.fd_t {
    var z: [std.fs.max_path_bytes:0]u8 = undefined;
    if (path.len >= z.len) return null;
    @memcpy(z[0..path.len], path);
    z[path.len] = 0;
    const rc = linux.open(&z, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return null;
    return @intCast(rc);
}

const testing = std.testing;

test "finds the cgroup2 mount" {
    const info =
        \\37 23 0:28 / /sys/fs/cgroup rw,relatime - tmpfs tmpfs rw,mode=755
        \\38 37 0:29 / /sys/fs/cgroup/cpu rw,relatime - cgroup cgroup rw,cpu
        \\47 37 0:38 / /sys/fs/cgroup/unified rw,relatime - cgroup2 cgroup2 rw
        \\
    ;
    var buf: [64]u8 = undefined;
    try testing.expectEqualStrings("/sys/fs/cgroup/unified", mountPoint(info, "cgroup2", &buf).?);
    try testing.expectEqual(null, mountPoint(info, "bpf", &buf));
}

test "the kernel accepts the programs" {
    if (linux.geteuid() != 0) return error.SkipZigTest;
    var self: Interceptor = .{};
    defer self.deinit(testing.io);
    try self.createMaps();
    for ([_]bool{ false, true }) |v6| {
        for (std.enums.values(Hook)) |hook| _ = linux.close(try load(hook, self.slotValues(24010, v6, 24011)));
        try self.setLoopback(v6);
        var settings: programs.Settings = undefined;
        try testing.expect(ebpf.lookup(self.maps.get(.settings), &@as(u32, 0), &settings));
        try testing.expectEqual(@intFromBool(v6), settings.loopback);
    }
}

test "a partly built interceptor is released" {
    var self: Interceptor = .{};
    self.deinit(testing.io); // nothing created
    if (linux.geteuid() != 0) return;
    self.maps.set(.pending, try Map.pending.create());
    self.deinit(testing.io); // the first map only, as when the second fails
    try testing.expectEqual(@as(linux.fd_t, -1), self.maps.get(.pending));
}
