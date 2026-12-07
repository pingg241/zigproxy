//! The kernel half of Linux interception, as eBPF assembled at compile time.
//!
//! `connect4` / `connect6` run when a process in the cgroup calls connect()
//! on a TCP socket. They note the original destination under the socket's
//! cookie and point the socket at the relay instead. When the kernel then
//! sends the SYN, `sockops` moves that note to a key the relay can compute:
//! the connecting socket's local address and port, which the relay sees as
//! its peer.
//! The relay's own process is left alone, so its outgoing connections are
//! never redirected back into it.

const std = @import("std");
const builtin = @import("builtin");
const ebpf = @import("ebpf.zig");
const Insn = ebpf.Insn;

/// What `connect` records, read back by the relay.
pub const Origin = extern struct {
    /// Destination in network order; IPv4 as ::ffff:a.b.c.d.
    addr: [16]u8,
    /// Destination port in network order.
    port: u16,
    _pad: u16 = 0,
    pid: u32,
};

/// The relay's lookup key: the app socket's local address and port, which
/// is the relay's peer. A port alone is not enough: two sockets may share a
/// local port when their local addresses differ (127.0.0.1 and 127.0.0.2,
/// or IPv4 and IPv6).
pub const Key = extern struct {
    /// Local address in network order; IPv4 as ::ffff:a.b.c.d, which is
    /// also how an IPv6 socket talking IPv4 sees itself.
    addr: [16]u8,
    /// Local port in host order, as the sockops context gives it.
    port: u16,
    _pad: u16 = 0,
};

/// What can change while the programs are attached: one map write
/// switches both programs at once.
pub const Settings = extern struct {
    /// 1 to redirect loopback destinations too, else 0.
    loopback: u32,
};

pub const Slot = enum {
    /// LRU hash: socket cookie (u64) -> Origin, between connect and SYN.
    pending,
    /// LRU hash: Key -> Origin, until the relay picks it up.
    origins,
    /// Array of one `Settings`, changed while the programs run.
    settings,
    /// tgid of the relay, whose connections are never redirected.
    self_tgid,
    /// Relay port, in network order, as the context stores ports.
    relay_port,
    /// Relay IPv6 address (::1, or ::ffff:127.0.0.1 without IPv6 loopback),
    /// as the four 32-bit words the context stores.
    relay6_0,
    relay6_1,
    relay6_2,
    relay6_3,
};

pub const Values = A.Values;

/// Slot values for a relay on `relay_port`, in this process.
pub fn values(pending: i32, origins: i32, settings: i32, relay_port: u16, relay_v6: bool) Values {
    const relay6: [4]u32 = if (relay_v6)
        .{ 0, 0, 0, std.mem.nativeToBig(u32, 1) }
    else
        .{ 0, 0, mapped_word, @bitCast(loopback4) };
    return .{
        .pending = pending,
        .origins = origins,
        .settings = settings,
        .self_tgid = std.os.linux.getpid(),
        .relay_port = std.mem.nativeToBig(u16, relay_port),
        .relay6_0 = @bitCast(relay6[0]),
        .relay6_1 = @bitCast(relay6[1]),
        .relay6_2 = @bitCast(relay6[2]),
        .relay6_3 = @bitCast(relay6[3]),
    };
}

const Label = enum { allow, keep, mapped, loopback, v4key, store };
const A = ebpf.Assembler(Label, Slot);
const i = A.i;
const jump = A.jump;
const label = A.label;

/// Offsets in `struct bpf_sock_addr`.
const sock_addr = struct {
    const user_ip4 = 4;
    const user_ip6 = 8;
    const user_port = 24;
    const type_ = 32;
};

/// Offsets in `struct bpf_sock_ops`.
const sock_ops = struct {
    const op = 0;
    const family = 20;
    const local_ip4 = 28;
    const local_ip6 = 48;
    const local_port = 68;
    const tcp_connect_cb = 3;
};

comptime {
    // The programs read the first octet of an address as its low byte.
    if (builtin.cpu.arch.endian() != .little) @compileError("eBPF programs assume a little-endian host");
}

const sock_stream = 1;
const af_inet6 = 10;
/// 127.0.0.1 as the context stores it (network order, read as a native u32).
const loopback4: i32 = @bitCast(std.mem.nativeToBig(u32, 0x7f000001));
/// The third word of an IPv4-mapped IPv6 address (00 00 ff ff).
const mapped_word: u32 = std.mem.nativeToBig(u32, 0xffff);

// Stack layout shared by both connect programs.
const settings_key_at = -40; // u32 0
const key_at = -32; // u64 socket cookie
const origin_at = -24; // Origin

/// Common head: TCP only, not the relay itself. Leaves ctx in r6, the
/// destination port in r8 and the caller's tgid in r9.
const prologue = [_]A.Op{
    i(.mov(.r6, .r1)),
    i(.ldx(.word, .r2, .r6, sock_addr.type_)),
    jump(.jne, .r2, sock_stream, .allow),
    i(.ldx(.word, .r8, .r6, sock_addr.user_port)),
    i(.call(.get_current_pid_tgid)),
    i(.rsh(.r0, 32)),
    i(.mov(.r9, .r0)),
    A.value(.r2, .self_tgid),
    jump(.jeq, .r9, .r2, .allow),
};

/// Common tail: with the Origin's address already on the stack, store port
/// and pid, file it under the socket's cookie and allow the connect.
/// Expects the rewrite to the relay to follow.
const record = [_]A.Op{
    i(.stx(.half_word, .r10, origin_at + 16, .r8)),
    i(.st(.half_word, .r10, origin_at + 18, 0)),
    i(.stx(.word, .r10, origin_at + 20, .r9)),
    i(.mov(.r1, .r6)),
    i(.call(.get_socket_cookie)),
    i(.stx(.double_word, .r10, key_at, .r0)),
    A.map(.r1, .pending),
    i(.mov(.r2, .r10)),
    i(.add(.r2, key_at)),
    i(.mov(.r3, .r10)),
    i(.add(.r3, origin_at)),
    i(.mov(.r4, 0)),
    i(.call(.map_update_elem)),
};

/// For a loopback destination: allow it untouched unless loopback is
/// redirected. Keeps r6 to r9.
const check_loopback = [_]A.Op{
    i(.st(.word, .r10, settings_key_at, 0)),
    A.map(.r1, .settings),
    i(.mov(.r2, .r10)),
    i(.add(.r2, settings_key_at)),
    i(.call(.map_lookup_elem)),
    jump(.jeq, .r0, 0, .allow),
    i(.ldx(.word, .r2, .r0, @offsetOf(Settings, "loopback"))),
    jump(.jeq, .r2, 0, .allow),
};

const epilogue = [_]A.Op{
    label(.allow),
    i(.mov(.r0, 1)),
    i(.exit()),
};

pub const connect4 = A.assemble(&(prologue ++ [_]A.Op{
    i(.ldx(.word, .r7, .r6, sock_addr.user_ip4)),
    // Loopback (127/8) is redirected only when asked for, and never when it
    // is the relay itself.
    i(.mov(.r2, .r7)),
    i(.alu_and(.r2, 0xff)),
    jump(.jne, .r2, 127, .keep),
} ++ check_loopback ++ [_]A.Op{
    // Never the relay itself.
    jump(.jne, .r7, loopback4, .keep),
    A.value(.r2, .relay_port),
    jump(.jeq, .r8, .r2, .allow),
    label(.keep),
    i(.st(.double_word, .r10, origin_at, 0)),
    i(.st(.word, .r10, origin_at + 8, @bitCast(mapped_word))),
    i(.stx(.word, .r10, origin_at + 12, .r7)),
} ++ record ++ [_]A.Op{
    i(.st(.word, .r6, sock_addr.user_ip4, loopback4)),
    A.value(.r2, .relay_port),
    i(.stx(.word, .r6, sock_addr.user_port, .r2)),
} ++ epilogue));

pub const connect6 = A.assemble(&(prologue ++ [_]A.Op{
    // Copy the destination; on the way, tell whether it is loopback
    // (::1, or ::ffff:127.x.y.z).
    i(.ldx(.word, .r2, .r6, sock_addr.user_ip6 + 0)),
    i(.stx(.word, .r10, origin_at + 0, .r2)),
    i(.ldx(.word, .r3, .r6, sock_addr.user_ip6 + 4)),
    i(.stx(.word, .r10, origin_at + 4, .r3)),
    i(.alu_or(.r2, .r3)),
    i(.ldx(.word, .r3, .r6, sock_addr.user_ip6 + 8)),
    i(.stx(.word, .r10, origin_at + 8, .r3)),
    i(.ldx(.word, .r4, .r6, sock_addr.user_ip6 + 12)),
    i(.stx(.word, .r10, origin_at + 12, .r4)),
    jump(.jne, .r2, 0, .keep), // first 64 bits not zero: not loopback
    i(.mov(.r5, .r4)),
    i(.alu_and(.r5, 0xff)),
    jump(.jne, .r3, 0, .mapped),
    jump(.jne, .r4, @as(i32, @bitCast(std.mem.nativeToBig(u32, 1))), .keep),
    jump(.ja, .r0, 0, .loopback), // ::1
    label(.mapped),
    i(.alu(32, .mov, .r2, @as(i32, @bitCast(mapped_word)))),
    jump(.jne, .r3, .r2, .keep),
    jump(.jne, .r5, 127, .keep),
    label(.loopback),
} ++ check_loopback ++ [_]A.Op{
    A.value(.r2, .relay_port),
    jump(.jeq, .r8, .r2, .allow),
    label(.keep),
} ++ record ++ [_]A.Op{
    A.value(.r2, .relay6_0),
    i(.stx(.word, .r6, sock_addr.user_ip6 + 0, .r2)),
    A.value(.r2, .relay6_1),
    i(.stx(.word, .r6, sock_addr.user_ip6 + 4, .r2)),
    A.value(.r2, .relay6_2),
    i(.stx(.word, .r6, sock_addr.user_ip6 + 8, .r2)),
    A.value(.r2, .relay6_3),
    i(.stx(.word, .r6, sock_addr.user_ip6 + 12, .r2)),
    A.value(.r2, .relay_port),
    i(.stx(.word, .r6, sock_addr.user_port, .r2)),
} ++ epilogue));

// Stack layout of sockops.
const cookie_at = -32; // u64
const port_key_at = -24; // Key

pub const sockops = A.assemble(&[_]A.Op{
    i(.mov(.r6, .r1)),
    i(.ldx(.word, .r2, .r6, sock_ops.op)),
    jump(.jne, .r2, sock_ops.tcp_connect_cb, .allow),
    i(.call(.get_socket_cookie)),
    i(.stx(.double_word, .r10, cookie_at, .r0)),
    A.map(.r1, .pending),
    i(.mov(.r2, .r10)),
    i(.add(.r2, cookie_at)),
    i(.call(.map_lookup_elem)),
    jump(.jeq, .r0, 0, .allow),
    i(.mov(.r7, .r0)),
    // Key.addr: the local address, IPv4 mapped into IPv6.
    i(.ldx(.word, .r2, .r6, sock_ops.family)),
    jump(.jne, .r2, af_inet6, .v4key),
} ++ copyWords(sock_ops.local_ip6, port_key_at, 4) ++ [_]A.Op{
    jump(.ja, .r0, 0, .store),
    label(.v4key),
    i(.st(.double_word, .r10, port_key_at, 0)),
    i(.st(.word, .r10, port_key_at + 8, @bitCast(mapped_word))),
} ++ copyWords(sock_ops.local_ip4, port_key_at + 12, 1) ++ [_]A.Op{
    label(.store),
    // Key.port and the padding after it, in one little-endian word.
    i(.ldx(.word, .r3, .r6, sock_ops.local_port)),
    i(.stx(.word, .r10, port_key_at + 16, .r3)),
    A.map(.r1, .origins),
    i(.mov(.r2, .r10)),
    i(.add(.r2, port_key_at)),
    i(.mov(.r3, .r7)),
    i(.mov(.r4, 0)),
    i(.call(.map_update_elem)),
    A.map(.r1, .pending),
    i(.mov(.r2, .r10)),
    i(.add(.r2, cookie_at)),
    i(.call(.map_delete_elem)),
} ++ epilogue);

/// Copies `n` 32-bit words from the context (in r6) to the stack.
fn copyWords(comptime from: i16, comptime to: i16, comptime n: usize) [2 * n]A.Op {
    var ops: [2 * n]A.Op = undefined;
    for (0..n) |k| {
        const at: i16 = 4 * @as(i16, @intCast(k));
        ops[2 * k] = i(.ldx(.word, .r3, .r6, from + at));
        ops[2 * k + 1] = i(.stx(.word, .r10, to + at, .r3));
    }
    return ops;
}

test "programs assemble" {
    try std.testing.expect(connect4.insns.len > 20);
    try std.testing.expect(connect6.insns.len > connect4.insns.len);
    try std.testing.expect(sockops.insns.len > 10);
}
