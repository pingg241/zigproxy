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
//!
//! UDP has no handshake to hang a note on, and one socket may send to many
//! destinations, so each flow (a process and a destination) gets an address
//! of its own instead: a loopback address 127.x.y.z, filed in `flows` with
//! what it stands for. `connect` and `sendmsg` send the flow to that
//! address at the relay's UDP port; the relay learns which address a
//! datagram came to (IP_PKTINFO) and so the flow, and answers from it.
//! `reply` shows the application the real peer instead (recvmsg,
//! getpeername). Native IPv6 cannot be sent to an IPv4 loopback address
//! (udpv6_sendmsg refuses the rewrite), and IPv6 loopback has one address,
//! so native IPv6 UDP is refused (EPERM), and an application that tries
//! IPv6 first uses IPv4. The kernel cannot know whether a rule would have
//! sent it direct, so this errs towards nothing leaking around a proxy.

const std = @import("std");
const builtin = @import("builtin");
const ebpf = @import("ebpf.zig");
const Insn = ebpf.Insn;
const Reg = ebpf.Reg;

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

/// The address of a UDP flow, as the context stores an IPv4 address.
pub const FlowAddress = u32;

/// What a flow address stands for: where the datagram was going, and
/// which socket sent it (so that a socket shared by several processes is
/// still one holder, and a new socket on the same port is another).
pub const Flow = extern struct {
    origin: Origin,
    /// The sending socket's cookie.
    socket: u64,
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
    /// LRU hash: FlowAddress -> Flow, while the flow is in use.
    flows,
    /// Array of one `Settings`, changed while the programs run.
    settings,
    /// tgid of the relay, whose connections are never redirected.
    self_tgid,
    /// Relay port, in network order, as the context stores ports.
    relay_port,
    /// The relay's UDP port, likewise.
    udp_port,
    /// Relay IPv6 address (::1, or ::ffff:127.0.0.1 without IPv6 loopback),
    /// as the four 32-bit words the context stores.
    relay6_0,
    relay6_1,
    relay6_2,
    relay6_3,
};

pub const Values = A.Values;

/// The maps, by their fds.
pub const Maps = struct { pending: i32, origins: i32, flows: i32, settings: i32 };

/// Slot values for relays on `relay_port` (TCP) and `udp_port`, in this
/// process.
pub fn values(maps: Maps, relay_port: u16, relay_v6: bool, udp_port: u16) Values {
    const relay6: [4]u32 = if (relay_v6)
        .{ 0, 0, 0, std.mem.nativeToBig(u32, 1) }
    else
        .{ 0, 0, mapped_word, @bitCast(loopback4) };
    return .{
        .pending = maps.pending,
        .origins = maps.origins,
        .flows = maps.flows,
        .settings = maps.settings,
        .self_tgid = std.os.linux.getpid(),
        .relay_port = std.mem.nativeToBig(u16, relay_port),
        .udp_port = std.mem.nativeToBig(u16, udp_port),
        .relay6_0 = @bitCast(relay6[0]),
        .relay6_1 = @bitCast(relay6[1]),
        .relay6_2 = @bitCast(relay6[2]),
        .relay6_3 = @bitCast(relay6[3]),
    };
}

const Label = enum { allow, keep, mapped, loopback, v4key, store, udp, udp_keep, native, udp_mapped, claim, use, refuse };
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
    const protocol = 36;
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
const ipproto_udp = 17;
const af_inet6 = 10;
/// 127.0.0.1 as the context stores it (network order, read as a native u32).
const loopback4: i32 = @bitCast(std.mem.nativeToBig(u32, 0x7f000001));
/// The third word of an IPv4-mapped IPv6 address (00 00 ff ff).
const mapped_word: u32 = std.mem.nativeToBig(u32, 0xffff);

// Stack layout shared by the connect and sendmsg programs.
const fa_at = -56; // FlowAddress
const settings_key_at = -48; // u32 0
const key_at = -40; // u64 socket cookie
const origin_at = -32; // Origin; for UDP the start of a Flow
const flow_words = @sizeOf(Flow) / 4;

comptime {
    std.debug.assert(@offsetOf(Flow, "origin") == 0 and origin_at + @sizeOf(Flow) == 0);
}

/// Common head: not the relay itself. Leaves ctx in r6, the destination
/// port in r8 and the caller's tgid in r9.
const prologue = [_]A.Op{
    i(.mov(.r6, .r1)),
    i(.ldx(.word, .r8, .r6, sock_addr.user_port)),
    i(.call(.get_current_pid_tgid)),
    i(.rsh(.r0, 32)),
    i(.mov(.r9, .r0)),
    A.value(.r2, .self_tgid),
    jump(.jeq, .r9, .r2, .allow),
};

/// For connect: UDP goes to `.udp`, other datagrams are left alone, and
/// TCP falls through.
const by_protocol = [_]A.Op{
    i(.ldx(.word, .r2, .r6, sock_addr.protocol)),
    jump(.jeq, .r2, ipproto_udp, .udp),
    i(.ldx(.word, .r2, .r6, sock_addr.type_)),
    jump(.jne, .r2, sock_stream, .allow),
};

/// For sendmsg: UDP only (not UDP-Lite, which shares the hook).
const udp_only = [_]A.Op{
    i(.ldx(.word, .r2, .r6, sock_addr.protocol)),
    jump(.jne, .r2, ipproto_udp, .allow),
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

pub const connect4 = A.assemble(&(prologue ++ by_protocol ++ [_]A.Op{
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
    jump(.ja, .r0, 0, .allow),
} ++ udp4 ++ epilogue));

pub const connect6 = A.assemble(&(prologue ++ by_protocol ++ [_]A.Op{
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
    jump(.ja, .r0, 0, .allow),
} ++ udp6 ++ epilogue));

pub const sendmsg4 = A.assemble(&(prologue ++ udp_only ++ udp4 ++ epilogue));

pub const sendmsg6 = A.assemble(&(prologue ++ udp_only ++ udp6 ++ epilogue));

/// From `.udp`, with the IPv4 destination in r7: never broadcast,
/// multicast or DHCP; loopback only when asked. Never straight to the
/// relay's UDP port, which is refused: a datagram there is carried as
/// whichever flow the address it is sent to stands for, so one process
/// could send as another's flow, around its own rules.
const udp_checks = [_]A.Op{
    i(.alu(32, .mov, .r2, .r7)),
    i(.alu(32, .alu_and, .r2, 0xff)),
    jump(.jge, .r2, 224, .allow),
    jump(.jeq, .r8, std.mem.nativeToBig(u16, 67), .allow),
    jump(.jeq, .r8, std.mem.nativeToBig(u16, 68), .allow),
    jump(.jne, .r2, 127, .udp_keep),
    A.value(.r2, .udp_port),
    jump(.jeq, .r8, .r2, .refuse),
} ++ check_loopback ++ [_]A.Op{
    label(.udp_keep),
    // The Flow: ::ffff:r7, port r8 (and zero padding), pid r9, the
    // socket's cookie.
    i(.mov(.r1, .r6)),
    i(.call(.get_socket_cookie)),
    i(.stx(.double_word, .r10, origin_at + @offsetOf(Flow, "socket"), .r0)),
    i(.mov(.r2, 0)),
    i(.stx(.double_word, .r10, origin_at, .r2)),
    i(.alu(32, .mov, .r2, @as(i32, @bitCast(mapped_word)))),
    i(.stx(.word, .r10, origin_at + 8, .r2)),
    i(.stx(.word, .r10, origin_at + 12, .r7)),
    i(.stx(.word, .r10, origin_at + 16, .r8)),
    i(.stx(.word, .r10, origin_at + 20, .r9)),
} ++ flow_address;

/// The flow's address into the stack at `fa_at`, then on to `.use`; or,
/// if every place it may take is someone else's, the send is refused.
/// The address comes from a hash of the Flow, so a flow keeps it while
/// in use without a second map; a few next places are tried in turn.
const flow_address = hash ++ probes(8) ++ [_]A.Op{
    jump(.ja, .r0, 0, .refuse),
    label(.claim),
    A.map(.r1, .flows),
    i(.mov(.r2, .r10)),
    i(.add(.r2, fa_at)),
    i(.mov(.r3, .r10)),
    i(.add(.r3, origin_at)),
    i(.mov(.r4, bpf_noexist)),
    i(.call(.map_update_elem)),
    jump(.jeq, .r0, 0, .use), // or taken a moment ago
    label(.refuse),
    i(.mov(.r0, 0)),
    i(.exit()),
    label(.use),
};

const bpf_noexist = 1;

/// r7 = a 32-bit hash of the Flow on the stack (each word times its own
/// odd constant, then a murmur-style finish).
const hash = [_]A.Op{i(.mov(.r7, 0))} ++ mixes() ++ [_]A.Op{
    i(.alu(32, .mov, .r2, .r7)),
    i(.alu(32, .rsh, .r2, 15)),
    i(.alu(32, .xor, .r7, .r2)),
    i(.alu(32, .mul, .r7, @as(i32, @bitCast(@as(u32, 2246822519))))),
    i(.alu(32, .mov, .r2, .r7)),
    i(.alu(32, .rsh, .r2, 13)),
    i(.alu(32, .xor, .r7, .r2)),
};

/// r7 ^= each word of the Flow times its constant.
fn mixes() [3 * flow_words]A.Op {
    const k = [flow_words]u32{ 2654435761, 40503, 2246822519, 3266489917, 2028178513, 374761393, 668265263, 3432918353 };
    var ops: [3 * flow_words]A.Op = undefined;
    for (0..flow_words) |w| ops[3 * w ..][0..3].* = .{
        i(.ldx(.word, .r2, .r10, origin_at + 4 * @as(i16, @intCast(w)))),
        i(.alu(32, .mul, .r2, @as(i32, @bitCast(k[w])))),
        i(.alu(32, .xor, .r7, .r2)),
    };
    return ops;
}

/// Tries the places hash + 0 .. n-1: a free one is claimed, one already
/// holding this Flow is used.
fn probes(comptime n: usize) [n * probe_len]A.Op {
    @setEvalBranchQuota(100 * n * probe_len);
    var ops: [n * probe_len]A.Op = undefined;
    for (0..n) |k| ops[k * probe_len ..][0..probe_len].* = probe(@intCast(k));
    return ops;
}

const probe_len = probe(0).len;

fn probe(comptime k: i32) [13 + 4 * flow_words]A.Op {
    return .{
        // 127.o.x.y with o odd (never 127.0.0.x) and y < 128 (never the
        // loopback broadcast), as the context stores it.
        i(.alu(32, .mov, .r2, .r7)),
        i(.alu(32, .add, .r2, k)),
        i(.alu(32, .lsh, .r2, 8)),
        i(.alu(32, .alu_or, .r2, 0x17f)),
        i(.alu(32, .alu_and, .r2, 0x7fffffff)),
        i(.stx(.word, .r10, fa_at, .r2)),
        A.map(.r1, .flows),
        i(.mov(.r2, .r10)),
        i(.add(.r2, fa_at)),
        i(.call(.map_lookup_elem)),
        jump(.jeq, .r0, 0, .claim),
        // r4 = whatever differs between that Flow and ours.
        i(.mov(.r4, 0)),
    } ++ differs() ++ [_]A.Op{
        jump(.jeq, .r4, 0, .use),
    };
}

/// r4 |= each word of the Flow at r0 ^ the same word of ours.
fn differs() [4 * flow_words]A.Op {
    var ops: [4 * flow_words]A.Op = undefined;
    for (0..flow_words) |w| {
        const at = 4 * @as(i16, @intCast(w));
        ops[4 * w ..][0..4].* = .{
            i(.ldx(.word, .r3, .r0, at)),
            i(.ldx(.word, .r5, .r10, origin_at + at)),
            i(.alu(64, .xor, .r3, .r5)),
            i(.alu(64, .alu_or, .r4, .r3)),
        };
    }
    return ops;
}

const udp4 = [_]A.Op{
    label(.udp),
    i(.ldx(.word, .r7, .r6, sock_addr.user_ip4)),
} ++ udp_checks ++ [_]A.Op{
    i(.ldx(.word, .r2, .r10, fa_at)),
    i(.stx(.word, .r6, sock_addr.user_ip4, .r2)),
    A.value(.r2, .udp_port),
    i(.stx(.word, .r6, sock_addr.user_port, .r2)),
    jump(.ja, .r0, 0, .allow),
};

/// IPv4-mapped destinations as `udp4`; native IPv6 is refused, except
/// multicast, and loopback while it is not intercepted.
const udp6 = [_]A.Op{
    label(.udp),
    i(.ldx(.word, .r2, .r6, sock_addr.user_ip6 + 0)),
    i(.ldx(.word, .r3, .r6, sock_addr.user_ip6 + 4)),
    i(.ldx(.word, .r4, .r6, sock_addr.user_ip6 + 8)),
    i(.ldx(.word, .r7, .r6, sock_addr.user_ip6 + 12)),
    i(.alu(32, .mov, .r5, .r2)),
    i(.alu(32, .alu_and, .r5, 0xff)),
    jump(.jeq, .r5, 0xff, .allow), // ff00::/8
    i(.alu(64, .alu_or, .r2, .r3)),
    jump(.jne, .r2, 0, .native),
    i(.alu(32, .mov, .r5, @as(i32, @bitCast(mapped_word)))),
    jump(.jeq, .r4, .r5, .udp_mapped),
    jump(.jne, .r4, 0, .native),
    jump(.jne, .r7, @as(i32, @bitCast(std.mem.nativeToBig(u32, 1))), .native),
} ++ check_loopback ++ [_]A.Op{ // ::1
    label(.native),
    i(.mov(.r0, 0)),
    i(.exit()),
    label(.udp_mapped),
} ++ udp_checks ++ [_]A.Op{
    i(.mov(.r2, 0)),
    i(.stx(.word, .r6, sock_addr.user_ip6 + 0, .r2)),
    i(.stx(.word, .r6, sock_addr.user_ip6 + 4, .r2)),
    i(.alu(32, .mov, .r2, @as(i32, @bitCast(mapped_word)))),
    i(.stx(.word, .r6, sock_addr.user_ip6 + 8, .r2)),
    i(.ldx(.word, .r2, .r10, fa_at)),
    i(.stx(.word, .r6, sock_addr.user_ip6 + 12, .r2)),
    A.value(.r2, .udp_port),
    i(.stx(.word, .r6, sock_addr.user_port, .r2)),
    jump(.ja, .r0, 0, .allow),
};

/// recvmsg and getpeername on an IPv4 socket: a peer that is a flow
/// address at the relay's UDP port is shown as the flow's destination.
pub const reply4 = A.assemble(&(reply_head ++ [_]A.Op{
    i(.ldx(.word, .r2, .r6, sock_addr.user_ip4)),
} ++ reply_lookup ++ [_]A.Op{
    i(.ldx(.word, .r2, .r0, 8)), // only IPv4 destinations
    i(.alu(32, .mov, .r3, @as(i32, @bitCast(mapped_word)))),
    jump(.jne, .r2, .r3, .allow),
    i(.ldx(.word, .r2, .r0, 12)),
    i(.stx(.word, .r6, sock_addr.user_ip4, .r2)),
} ++ reply_port ++ epilogue));

/// The same on an IPv6 socket, where the peer is ::ffff:127.x.y.z.
pub const reply6 = A.assemble(&(reply_head ++ [_]A.Op{
    i(.ldx(.word, .r2, .r6, sock_addr.user_ip6 + 0)),
    i(.ldx(.word, .r3, .r6, sock_addr.user_ip6 + 4)),
    i(.alu(64, .alu_or, .r2, .r3)),
    jump(.jne, .r2, 0, .allow),
    i(.ldx(.word, .r2, .r6, sock_addr.user_ip6 + 8)),
    i(.alu(32, .mov, .r3, @as(i32, @bitCast(mapped_word)))),
    jump(.jne, .r2, .r3, .allow),
    i(.ldx(.word, .r2, .r6, sock_addr.user_ip6 + 12)),
} ++ reply_lookup ++ copyWordsFrom(.r0, 0, sock_addr.user_ip6, 4) ++ reply_port ++ epilogue));

const reply_head = [_]A.Op{
    i(.mov(.r6, .r1)),
    i(.ldx(.word, .r2, .r6, sock_addr.protocol)),
    jump(.jne, .r2, ipproto_udp, .allow),
    i(.ldx(.word, .r2, .r6, sock_addr.user_port)),
    A.value(.r3, .udp_port),
    jump(.jne, .r2, .r3, .allow),
};

/// With the flow address in r2: r0 = its Origin, or allow if none.
const reply_lookup = [_]A.Op{
    i(.stx(.word, .r10, fa_at, .r2)),
    A.map(.r1, .flows),
    i(.mov(.r2, .r10)),
    i(.add(.r2, fa_at)),
    i(.call(.map_lookup_elem)),
    jump(.jeq, .r0, 0, .allow),
};

const reply_port = [_]A.Op{
    i(.ldx(.word, .r2, .r0, 16)),
    i(.stx(.word, .r6, sock_addr.user_port, .r2)),
};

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

/// Copies `n` 32-bit words from `from` + `at` to the context (in r6) at `to`.
fn copyWordsFrom(comptime from: Reg, comptime at: i16, comptime to: i16, comptime n: usize) [2 * n]A.Op {
    var ops: [2 * n]A.Op = undefined;
    for (0..n) |k| {
        const off: i16 = 4 * @as(i16, @intCast(k));
        ops[2 * k] = i(.ldx(.word, .r3, from, at + off));
        ops[2 * k + 1] = i(.stx(.word, .r6, to + off, .r3));
    }
    return ops;
}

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
    try std.testing.expect(sendmsg4.insns.len > 20);
    try std.testing.expect(sendmsg6.insns.len > sendmsg4.insns.len);
    try std.testing.expect(reply6.insns.len > reply4.insns.len);
    try std.testing.expect(connect6.insns.len > connect4.insns.len);
    try std.testing.expect(sockops.insns.len > 10);
}
