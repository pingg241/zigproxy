//! Who owns a connection, a listening port or a UDP socket, from the
//! system's tables, and a process's executable.

const std = @import("std");
const windows = std.os.windows;
const Endpoint = @import("core").ip.Endpoint;

/// Finds owners in the TCP and UDP tables, reusing one buffer between
/// lookups.
pub const Table = struct {
    gpa: std.mem.Allocator,
    buf: []align(4) u8 = &.{},

    pub fn deinit(t: *Table) void {
        t.gpa.free(t.buf);
    }

    /// The process with a TCP connection from `local` to `remote`.
    pub fn pid(t: *Table, local: Endpoint, remote: Endpoint) ?u32 {
        // A dual-stack socket's IPv4 connections are listed with the IPv6
        // ones, under mapped addresses: as `Endpoint` holds IPv4 anyway.
        if (local.isV4()) if (t.connection(Row4, local, remote)) |p| return p;
        return t.connection(Row6, local, remote);
    }

    fn connection(t: *Table, comptime Row: type, local: Endpoint, remote: Endpoint) ?u32 {
        for (t.fetch(Row) orelse return null) |r| {
            if (r.local.is(local) and r.remote.is(remote)) return r.pid;
        }
        return null;
    }

    /// Marks in `peers` the remote port of every TCP connection on local
    /// `port`, in any state but listening: TIME_WAIT included.
    pub fn peersOf(t: *Table, port: u16, peers: *std.StaticBitSet(1 << 16)) void {
        inline for (.{ Row4, Row6 }) |Row| if (t.fetch(Row)) |rows| {
            for (rows) |r| {
                if (r.state != state_listen and r.local.portNumber() == port) peers.set(r.remote.portNumber());
            }
        };
    }

    /// Whether `owner` listens on TCP `port`; null if the table cannot be read.
    pub fn listening(t: *Table, owner: u32, port: u16) ?bool {
        var read = false;
        inline for (.{ Row4, Row6 }) |Row| if (t.fetch(Row)) |rows| {
            read = true;
            for (rows) |r| {
                if (r.state == state_listen and r.pid == owner and r.local.portNumber() == port) return true;
            }
        };
        return if (read) false else null;
    }

    /// The process with a UDP socket bound to `local`, or to its port on
    /// every address; for IPv4, a dual-stack socket's too.
    pub fn udpPid(t: *Table, local: Endpoint) ?u32 {
        if (local.isV4()) if (t.bound(UdpRow4, local)) |p| return p;
        return t.bound(UdpRow6, local);
    }

    fn bound(t: *Table, comptime Row: type, local: Endpoint) ?u32 {
        var any: ?u32 = null;
        for (t.fetch(Row) orelse return null) |r| {
            if (r.local.portNumber() != local.port) continue;
            if (r.local.is(local)) return r.pid;
            if (r.local.isAny()) any = r.pid;
        }
        return any;
    }

    /// The table's rows, or null if it cannot be read.
    fn fetch(t: *Table, comptime Row: type) ?[]align(4) const Row {
        var size: u32 = @intCast(t.buf.len);
        for (0..4) |_| {
            const buf = if (t.buf.len > 0) t.buf.ptr else null;
            const rc = switch (Row.kind) {
                .tcp => GetExtendedTcpTable(buf, &size, .FALSE, Row.family, tcp_table_owner_pid_all, 0),
                .udp => GetExtendedUdpTable(buf, &size, .FALSE, Row.family, udp_table_owner_pid, 0),
            };
            switch (rc) {
                0 => {
                    const count = std.mem.readInt(u32, t.buf[0..4], .little);
                    return @alignCast(std.mem.bytesAsSlice(Row, t.buf[4..][0 .. count * @sizeOf(Row)]));
                },
                @backingInt(windows.Win32Error.INSUFFICIENT_BUFFER) => {
                    // Connections come and go between the two calls: leave room.
                    t.gpa.free(t.buf);
                    t.buf = t.gpa.alignedAlloc(u8, .@"4", size + size / 4) catch &.{};
                    size = @intCast(t.buf.len);
                },
                else => return null,
            }
        }
        return null;
    }
};

/// The full path of `pid`'s executable, or "" if it cannot be read (it
/// exited, or belongs to the system).
pub fn exePath(pid: u32, buf: []u8) []const u8 {
    const process = OpenProcess(process_query_limited_information, .FALSE, pid) orelse return "";
    defer windows.CloseHandle(process);
    var wide: [32 * 1024]u16 = undefined;
    var len: u32 = wide.len;
    if (!QueryFullProcessImageNameW(process, 0, &wide, &len).toBool()) return "";
    const n = std.unicode.utf16LeToUtf8(buf, wide[0..len]) catch return "";
    return buf[0..n];
}

/// TCP table rows (MIB_TCPROW_OWNER_PID, MIB_TCP6ROW_OWNER_PID). A port is
/// stored in network order in the low two bytes of a 32-bit field.
const Row4 = extern struct {
    const kind: Kind = .tcp;
    const family = af_inet;
    state: u32,
    local: Side4,
    remote: Side4,
    pid: u32,
};

const Side4 = extern struct {
    addr: [4]u8,
    port: [4]u8,

    fn is(s: Side4, e: Endpoint) bool {
        return std.mem.eql(u8, &s.addr, e.addr[12..16]) and s.portNumber() == e.port;
    }

    fn portNumber(s: Side4) u16 {
        return std.mem.readInt(u16, s.port[0..2], .big);
    }

    fn isAny(s: Side4) bool {
        return std.mem.allEqual(u8, &s.addr, 0);
    }
};

const Row6 = extern struct {
    const kind: Kind = .tcp;
    const family = af_inet6;
    local: Side6,
    remote: Side6,
    state: u32,
    pid: u32,
};

const Side6 = extern struct {
    addr: [16]u8,
    scope_id: u32,
    port: [4]u8,

    fn is(s: Side6, e: Endpoint) bool {
        return std.mem.eql(u8, &s.addr, &e.addr) and s.portNumber() == e.port;
    }

    fn portNumber(s: Side6) u16 {
        return std.mem.readInt(u16, s.port[0..2], .big);
    }

    fn isAny(s: Side6) bool {
        return std.mem.allEqual(u8, &s.addr, 0);
    }
};

/// UDP table rows (MIB_UDPROW_OWNER_PID, MIB_UDP6ROW_OWNER_PID): a local
/// side only.
const UdpRow4 = extern struct {
    const kind: Kind = .udp;
    const family = af_inet;
    local: Side4,
    pid: u32,
};
const UdpRow6 = extern struct {
    const kind: Kind = .udp;
    const family = af_inet6;
    local: Side6,
    pid: u32,
};

comptime {
    std.debug.assert(@sizeOf(Row4) == 24);
    std.debug.assert(@sizeOf(Row6) == 56);
    std.debug.assert(@sizeOf(UdpRow4) == 12);
    std.debug.assert(@sizeOf(UdpRow6) == 28);
}

const Kind = enum { tcp, udp };
const af_inet = 2;
const af_inet6 = 23;
const tcp_table_owner_pid_all = 5;
const udp_table_owner_pid = 1;
const state_listen = 2;
const process_query_limited_information = 0x1000;

extern "iphlpapi" fn GetExtendedTcpTable(table: ?*anyopaque, size: *u32, sorted: windows.BOOL, family: u32, class: c_int, reserved: u32) callconv(.winapi) u32;
extern "iphlpapi" fn GetExtendedUdpTable(table: ?*anyopaque, size: *u32, sorted: windows.BOOL, family: u32, class: c_int, reserved: u32) callconv(.winapi) u32;
extern "kernel32" fn OpenProcess(access: u32, inherit: windows.BOOL, pid: u32) callconv(.winapi) ?windows.HANDLE;
extern "kernel32" fn QueryFullProcessImageNameW(process: windows.HANDLE, flags: u32, name: [*]u16, size: *u32) callconv(.winapi) windows.BOOL;

test "a dual-stack socket is found for IPv4" {
    // The standard library cannot make one, so Winsock does.
    const ws2 = windows.ws2_32;
    var wsa: [512]u8 align(8) = undefined;
    try std.testing.expectEqual(0, Winsock.WSAStartup(0x0202, &wsa));
    defer _ = Winsock.WSACleanup();
    const sock = Winsock.socket(ws2.AF.INET6, ws2.SOCK.DGRAM, 0);
    try std.testing.expect(sock != ~@as(usize, 0));
    defer _ = Winsock.closesocket(sock);
    const off: u32 = 0;
    try std.testing.expectEqual(0, Winsock.setsockopt(sock, 41, 27, std.mem.asBytes(&off), @sizeOf(u32))); // IPPROTO_IPV6, IPV6_V6ONLY
    var addr: ws2.sockaddr.in6 = .{ .port = 0, .flowinfo = 0, .addr = @splat(0), .scope_id = 0 };
    var len: i32 = @sizeOf(ws2.sockaddr.in6);
    try std.testing.expectEqual(0, Winsock.bind(sock, &addr, len));
    try std.testing.expectEqual(0, Winsock.getsockname(sock, &addr, &len));

    var t: Table = .{ .gpa = std.testing.allocator };
    defer t.deinit();
    const v4: Endpoint = .{ .addr = mapped_prefix ++ [_]u8{ 127, 0, 0, 1 }, .port = std.mem.bigToNative(u16, addr.port) };
    try std.testing.expectEqual(GetCurrentProcessId(), t.udpPid(v4).?);
}

const mapped_prefix = @import("core").ip.mapped_prefix;
extern "kernel32" fn GetCurrentProcessId() callconv(.winapi) u32;

const Winsock = struct {
    const Socket = usize;
    const in6 = windows.ws2_32.sockaddr.in6;
    extern "ws2_32" fn WSAStartup(version: u16, data: *anyopaque) callconv(.winapi) i32;
    extern "ws2_32" fn WSACleanup() callconv(.winapi) i32;
    extern "ws2_32" fn socket(family: i32, kind: i32, protocol: i32) callconv(.winapi) Socket;
    extern "ws2_32" fn setsockopt(s: Socket, level: i32, name: i32, value: [*]const u8, len: i32) callconv(.winapi) i32;
    extern "ws2_32" fn bind(s: Socket, addr: *const in6, len: i32) callconv(.winapi) i32;
    extern "ws2_32" fn getsockname(s: Socket, addr: *in6, len: *i32) callconv(.winapi) i32;
    extern "ws2_32" fn closesocket(s: Socket) callconv(.winapi) i32;
};
