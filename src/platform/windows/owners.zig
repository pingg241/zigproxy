//! Who owns a connection, a listening port or a UDP socket, from the
//! system's tables, and a process's executable.

const std = @import("std");
const windows = std.os.windows;
const Endpoint = @import("core").ip.Endpoint;
const mapped_prefix = @import("core").ip.mapped_prefix;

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
        const v4 = std.mem.eql(u8, local.addr[0..12], &mapped_prefix);
        const rows = t.fetch(.tcp, if (v4) af_inet else af_inet6) orelse return null;
        if (v4) {
            for (std.mem.bytesAsSlice(Row4, rows)) |r| {
                if (r.local.is(local) and r.remote.is(remote)) return r.pid;
            }
        } else {
            for (std.mem.bytesAsSlice(Row6, rows)) |r| {
                if (r.local.is(local) and r.remote.is(remote)) return r.pid;
            }
        }
        return null;
    }

    /// Whether `owner` listens on TCP `port`; null if the table cannot be read.
    pub fn listening(t: *Table, owner: u32, port: u16) ?bool {
        var read = false;
        inline for (.{ .{ af_inet, Row4 }, .{ af_inet6, Row6 } }) |family| {
            if (t.fetch(.tcp, family[0])) |rows| {
                read = true;
                for (std.mem.bytesAsSlice(family[1], rows)) |r| {
                    if (r.state == state_listen and r.pid == owner and r.local.portNumber() == port) return true;
                }
            }
        }
        return if (read) false else null;
    }

    /// The process with a UDP socket bound to `local`, or to its port on
    /// every address.
    pub fn udpPid(t: *Table, local: Endpoint) ?u32 {
        const v4 = std.mem.eql(u8, local.addr[0..12], &mapped_prefix);
        const rows = t.fetch(.udp, if (v4) af_inet else af_inet6) orelse return null;
        return if (v4) bound(UdpRow4, rows, local) else bound(UdpRow6, rows, local);
    }

    fn bound(comptime Row: type, rows: []align(4) const u8, local: Endpoint) ?u32 {
        var any: ?u32 = null;
        for (std.mem.bytesAsSlice(Row, rows)) |r| {
            if (r.local.portNumber() != local.port) continue;
            if (r.local.is(local)) return r.pid;
            if (r.local.isAny()) any = r.pid;
        }
        return any;
    }

    const Kind = enum { tcp, udp };

    /// The table's rows, or null if it cannot be read.
    fn fetch(t: *Table, comptime kind: Kind, family: u32) ?[]align(4) u8 {
        var size: u32 = @intCast(t.buf.len);
        for (0..4) |_| {
            const buf = if (t.buf.len > 0) t.buf.ptr else null;
            const rc = switch (kind) {
                .tcp => GetExtendedTcpTable(buf, &size, .FALSE, family, tcp_table_owner_pid_all, 0),
                .udp => GetExtendedUdpTable(buf, &size, .FALSE, family, udp_table_owner_pid, 0),
            };
            switch (rc) {
                0 => {
                    const count = std.mem.readInt(u32, t.buf[0..4], .little);
                    const row: usize = switch (kind) {
                        .tcp => if (family == af_inet) @sizeOf(Row4) else @sizeOf(Row6),
                        .udp => if (family == af_inet) @sizeOf(UdpRow4) else @sizeOf(UdpRow6),
                    };
                    return t.buf[4..][0 .. count * row];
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
const UdpRow4 = extern struct { local: Side4, pid: u32 };
const UdpRow6 = extern struct { local: Side6, pid: u32 };

comptime {
    std.debug.assert(@sizeOf(Row4) == 24);
    std.debug.assert(@sizeOf(Row6) == 56);
    std.debug.assert(@sizeOf(UdpRow4) == 12);
    std.debug.assert(@sizeOf(UdpRow6) == 28);
}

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
