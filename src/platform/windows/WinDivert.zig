//! WinDivert 2.2, loaded at run time from the program's own directory, so
//! the program starts without it and says what is missing.

const WinDivert = @This();

const std = @import("std");
const windows = std.os.windows;

openFn: *const fn (filter: [*:0]const u8, layer: Layer, priority: i16, flags: Flags) callconv(.c) windows.HANDLE,
recvFn: *const fn (h: windows.HANDLE, packet: [*]u8, len: u32, recv_len: *u32, addr: *Address) callconv(.c) windows.BOOL,
sendFn: *const fn (h: windows.HANDLE, packet: [*]const u8, len: u32, send_len: ?*u32, addr: *const Address) callconv(.c) windows.BOOL,
shutdownFn: *const fn (h: windows.HANDLE, how: u32) callconv(.c) windows.BOOL,
closeFn: *const fn (h: windows.HANDLE) callconv(.c) windows.BOOL,
setParamFn: *const fn (h: windows.HANDLE, param: u32, value: u64) callconv(.c) windows.BOOL,

/// The largest packet the driver hands over.
pub const mtu_max = 40 + 0xffff;

pub const Layer = enum(u32) { network = 0, network_forward = 1, flow = 2, socket = 3, reflect = 4 };

pub const Flags = packed struct(u64) {
    sniff: bool = false,
    drop: bool = false,
    recv_only: bool = false,
    send_only: bool = false,
    no_install: bool = false,
    fragments: bool = false,
    _: u58 = 0,
};

/// WINDIVERT_ADDRESS.
pub const Address = extern struct {
    timestamp: i64,
    bits: packed struct(u32) {
        layer: u8,
        event: u8,
        sniffed: bool,
        outbound: bool,
        loopback: bool,
        impostor: bool,
        ipv6: bool,
        ip_checksum: bool,
        tcp_checksum: bool,
        udp_checksum: bool,
        _: u8,
    },
    _reserved: u32,
    data: extern union {
        network: extern struct { if_idx: u32, sub_if_idx: u32 },
        /// WINDIVERT_DATA_SOCKET: addresses as four host-order words, the
        /// least significant first, IPv4 mapped into IPv6; ports in host
        /// order.
        socket: extern struct {
            endpoint_id: u64,
            parent_endpoint_id: u64,
            process_id: u32,
            local_addr: [4]u32,
            remote_addr: [4]u32,
            local_port: u16,
            remote_port: u16,
            protocol: u8,
        },
        raw: [64]u8,
    },

    comptime {
        std.debug.assert(@sizeOf(Address) == 80);
    }
};

pub const LoadError = error{WinDivertMissing};

pub fn load() LoadError!WinDivert {
    const name = std.unicode.utf8ToUtf16LeStringLiteral("WinDivert.dll");
    // Never from the working directory or PATH, where anyone could plant one.
    const dll = LoadLibraryExW(name, null, load_library_search_application_dir | load_library_search_system32) orelse
        return error.WinDivertMissing;
    var self: WinDivert = undefined;
    inline for (.{
        .{ "openFn", "WinDivertOpen" },
        .{ "recvFn", "WinDivertRecv" },
        .{ "sendFn", "WinDivertSend" },
        .{ "shutdownFn", "WinDivertShutdown" },
        .{ "closeFn", "WinDivertClose" },
        .{ "setParamFn", "WinDivertSetParam" },
    }) |f| {
        const proc = GetProcAddress(dll, f[1]) orelse return error.WinDivertMissing;
        @field(self, f[0]) = @ptrCast(@alignCast(proc));
    }
    // The library stays loaded for the life of the process.
    return self;
}

pub const OpenError = error{
    /// Not running as administrator.
    AccessDenied,
    /// WinDivert64.sys is not beside WinDivert.dll.
    DriverMissing,
    /// The driver's signature was rejected, or security software blocked it.
    DriverBlocked,
    InvalidFilter,
    Unexpected,
};

pub fn open(w: WinDivert, filter: [*:0]const u8, layer: Layer, priority: i16, flags: Flags) OpenError!Handle {
    const h = w.openFn(filter, layer, priority, flags);
    if (h == windows.INVALID_HANDLE_VALUE) return switch (windows.GetLastError()) {
        .ACCESS_DENIED => error.AccessDenied,
        .FILE_NOT_FOUND => error.DriverMissing,
        .INVALID_IMAGE_HASH, .DRIVER_BLOCKED, .SERVICE_DISABLED => error.DriverBlocked,
        .INVALID_PARAMETER => error.InvalidFilter,
        else => error.Unexpected,
    };
    const handle: Handle = .{ .w = w, .raw = h };
    // Room for bursts: packets wait here while the loop is busy.
    _ = w.setParamFn(h, param_queue_length, 8192);
    return handle;
}

pub const Handle = struct {
    w: WinDivert,
    raw: windows.HANDLE,

    /// Blocks for the next packet. `error.Shutdown` once `shutdown` was called.
    pub fn recv(h: Handle, buf: []u8, addr: *Address) error{ Shutdown, Unexpected }![]u8 {
        var n: u32 = 0;
        if (h.w.recvFn(h.raw, buf.ptr, @intCast(buf.len), &n, addr).toBool()) return buf[0..n];
        return switch (windows.GetLastError()) {
            .NO_DATA, .OPERATION_ABORTED, .INVALID_HANDLE => error.Shutdown,
            else => error.Unexpected,
        };
    }

    pub fn send(h: Handle, packet: []const u8, addr: *const Address) error{Unexpected}!void {
        if (!h.w.sendFn(h.raw, packet.ptr, @intCast(packet.len), null, addr).toBool()) return error.Unexpected;
    }

    /// Ends `recv` calls in progress and to come; the handle stays open.
    pub fn shutdown(h: Handle) void {
        _ = h.w.shutdownFn(h.raw, shutdown_both);
    }

    pub fn close(h: Handle) void {
        _ = h.w.closeFn(h.raw);
    }
};

const param_queue_length = 0;
const shutdown_both = 3;
const load_library_search_application_dir = 0x200;
const load_library_search_system32 = 0x800;

extern "kernel32" fn LoadLibraryExW(name: [*:0]const u16, file: ?windows.HANDLE, flags: u32) callconv(.winapi) ?windows.HMODULE;
extern "kernel32" fn GetProcAddress(module: windows.HMODULE, name: [*:0]const u8) callconv(.winapi) ?windows.FARPROC;
