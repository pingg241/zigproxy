//! Linux interception: eBPF programs on a cgroup v2 point every TCP connect
//! made inside it at the relay, and tell the relay where it was going.

const Interceptor = @This();

const std = @import("std");
const Io = std.Io;
const net = Io.net;
const linux = std.os.linux;
const AttachType = linux.BPF.AttachType;
const engine = @import("engine");
const ebpf = @import("ebpf.zig");
const programs = @import("programs.zig");
const dns_sniffer = @import("dns_sniffer.zig");
const Options = @import("../root.zig").Options;

const log = std.log.scoped(.linux);

pending: linux.fd_t,
origins_map: linux.fd_t,
links: std.enums.EnumArray(Hook, linux.fd_t),
values: programs.Values,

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

/// Pending entries live only between connect() and the SYN; origins until
/// the relay accepts. LRU maps make a burst of abandoned ones harmless.
const map_entries = 16384;

pub fn init(io: Io, options: Options) InitError!Interceptor {
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const path = options.scope orelse try cgroup2Root(io, &path_buf);
    const cgroup = openDir(path) orelse {
        log.err("cannot open cgroup {s}", .{path});
        return error.CgroupUnavailable;
    };
    defer _ = linux.close(cgroup);

    var self: Interceptor = .{
        .pending = try ebpf.createMap(.lru_hash, u64, programs.Origin, map_entries),
        .origins_map = undefined,
        .links = .initFill(-1),
        .values = undefined,
    };
    errdefer self.deinit();
    self.origins_map = try ebpf.createMap(.lru_hash, programs.Key, programs.Origin, map_entries);
    self.values = programs.values(self.pending, self.origins_map, options.relay_port, options.relay_v6, options.loopback);

    for (std.enums.values(Hook)) |hook| {
        const prog = try self.load(hook);
        defer _ = linux.close(prog);
        self.links.set(hook, try ebpf.attach(prog, cgroup, hook.attachType()));
    }
    log.info("intercepting TCP in cgroup {s}", .{path});
    return self;
}

pub fn deinit(self: *Interceptor) void {
    for (self.links.values) |fd| if (fd >= 0) {
        _ = linux.close(fd);
    };
    _ = linux.close(self.pending);
    _ = linux.close(self.origins_map);
}

/// Starts or stops redirecting loopback destinations, without detaching.
pub fn setLoopback(self: *Interceptor, on: bool) ebpf.Error!void {
    self.values.loopback = @intFromBool(on);
    for ([_]Hook{ .connect4, .connect6 }) |hook| {
        const prog = try self.load(hook);
        defer _ = linux.close(prog);
        try ebpf.replace(self.links.get(hook), prog);
    }
}

fn load(self: *const Interceptor, hook: Hook) ebpf.Error!linux.fd_t {
    var verifier_log: [8192]u8 = undefined;
    const prog_type: linux.BPF.ProgType = if (hook == .sockops) .sock_ops else .cgroup_sock_addr;
    const loaded = switch (hook) {
        inline else => |h| load: {
            const insns = @field(programs, @tagName(h)).link(self.values);
            break :load ebpf.load(prog_type, h.attachType(), &insns, &verifier_log);
        },
    };
    return loaded catch |err| {
        log.err("{t} rejected: {s}", .{ hook, std.mem.sliceTo(&verifier_log, 0) });
        return err;
    };
}

/// Learns host names from every DNS answer on the host until canceled.
/// Without the right to sniff (CAP_NET_RAW), names are not learned: rules
/// by name never match and proxies are given addresses.
pub fn learnNames(io: Io, e: *engine.Engine) Io.Cancelable!void {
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
    const key: programs.Key = switch (peer) {
        .ip4 => |a| .{ .addr = mapped_prefix ++ a.bytes, .port = a.port },
        .ip6 => |a| .{ .addr = a.bytes, .port = a.port },
    };
    var o: programs.Origin = undefined;
    if (!ebpf.lookup(self.origins_map, &key, &o)) return null;
    ebpf.delete(self.origins_map, &key);
    return .{
        .dst = std.mem.readInt(u128, &o.addr, .big),
        .port = std.mem.bigToNative(u16, o.port),
        .pid = o.pid,
        .exe = exePath(io, o.pid, exe_buf),
    };
}

const mapped_prefix = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };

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
    var self: Interceptor = .{
        .pending = try ebpf.createMap(.lru_hash, u64, programs.Origin, 16),
        .origins_map = try ebpf.createMap(.lru_hash, programs.Key, programs.Origin, 16),
        .links = .initFill(-1),
        .values = undefined,
    };
    defer self.deinit();
    for ([_]bool{ false, true }) |v6| {
        self.values = programs.values(self.pending, self.origins_map, 24010, v6, v6);
        for (std.enums.values(Hook)) |hook| _ = linux.close(try self.load(hook));
    }
}
