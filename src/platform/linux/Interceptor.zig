//! Linux interception: eBPF programs on a cgroup v2 point every TCP connect
//! made inside it at the relay, and tell the relay where it was going.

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

const Map = enum {
    pending,
    origins,
    settings,

    /// Pending entries live only between connect() and the SYN; origins
    /// until the relay accepts. LRU maps make a burst of abandoned ones
    /// harmless.
    fn create(m: Map) ebpf.Error!linux.fd_t {
        const entries = 16384;
        return switch (m) {
            .pending => ebpf.createMap(.lru_hash, u64, programs.Origin, entries),
            .origins => ebpf.createMap(.lru_hash, programs.Key, programs.Origin, entries),
            .settings => ebpf.createMap(.array, u32, programs.Settings, 1),
        };
    }
};

const Hook = enum {
    connect4,
    connect6,
    sockops,

    fn attachType(h: Hook) AttachType {
        return switch (h) {
            .connect4 => .cgroup_inet4_connect,
            .connect6 => .cgroup_inet6_connect,
            .sockops => .cgroup_sock_ops,
        };
    }
};

pub const InitError = ebpf.Error || error{ NoCgroup2, CgroupUnavailable };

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
    const values = self.slotValues(options.relay_port, options.relay_v6);
    for (std.enums.values(Hook)) |hook| {
        const prog = try load(hook, values);
        defer _ = linux.close(prog);
        self.links.set(hook, try ebpf.attach(prog, cgroup, hook.attachType()));
    }
    log.info("intercepting TCP in cgroup {s}", .{path});
    return self;
}

/// Detaches the programs and frees the maps; safe on a partly built one.
pub fn deinit(self: *Interceptor, _: Io) void {
    for (self.links.values ++ self.maps.values) |fd| if (fd >= 0) {
        _ = linux.close(fd);
    };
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

fn slotValues(self: *const Interceptor, relay_port: u16, relay_v6: bool) programs.Values {
    return programs.values(self.maps.get(.pending), self.maps.get(.origins), self.maps.get(.settings), relay_port, relay_v6);
}

fn load(hook: Hook, values: programs.Values) ebpf.Error!linux.fd_t {
    var verifier_log: [8192]u8 = undefined;
    const prog_type: linux.BPF.ProgType = if (hook == .sockops) .sock_ops else .cgroup_sock_addr;
    const loaded = switch (hook) {
        inline else => |h| load: {
            const insns = @field(programs, @tagName(h)).link(values);
            break :load ebpf.load(prog_type, h.attachType(), &insns, &verifier_log);
        },
    };
    return loaded catch |err| {
        log.err("{t} rejected: {s}", .{ hook, std.mem.sliceTo(&verifier_log, 0) });
        return err;
    };
}

/// Not carried yet on Linux: datagrams go out as they were.
pub const UdpRoute = void;
pub const UdpRelay = engine.UdpRelay(UdpRoute);

pub fn replies(self: *Interceptor) UdpRelay.Replies {
    return .{ .ptr = self, .sendFn = struct {
        fn send(_: *anyopaque, _: Io, _: UdpRoute, _: std.Io.net.IpAddress, _: std.Io.net.IpAddress, _: []const u8) void {}
    }.send };
}

/// Learns host names from every DNS answer on the host until canceled
/// (interception itself runs in the kernel). Without the right to sniff
/// (CAP_NET_RAW), names are not learned: rules by name never match and
/// proxies are given addresses.
pub fn run(_: *Interceptor, io: Io, e: *engine.Engine, _: *UdpRelay) Io.Cancelable!void {
    const socket = dns_sniffer.open() catch |err| {
        log.warn("not learning host names from DNS: {t}", .{err});
        return;
    };
    defer socket.close(io);
    return dns_sniffer.run(io, socket, e, engine.Engine.observeDns);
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
        for (std.enums.values(Hook)) |hook| _ = linux.close(try load(hook, self.slotValues(24010, v6)));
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
