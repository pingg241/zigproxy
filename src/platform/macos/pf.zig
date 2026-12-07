//! pf, the packet filter, as macOS interception uses it.
//!
//! An outgoing TCP connection is sent round through the loopback interface
//! (`route-to`), where `rdr` points it at the relay; the relay then asks pf
//! where it was going (DIOCNATLOOK). The rules live in an anchor under
//! "com.apple/", which the system's own ruleset evaluates, so the user's
//! ruleset is never touched, and pf is enabled by reference: it is left as
//! it was found when the rules go.
//!
//! pf tells sockets apart by their owner's user, not by process. So the
//! relay's own connections are told from the rest by user: every user's
//! are intercepted but the relay's own, or only those of one user (the
//! scope). Loopback destinations are never intercepted: `rdr` cannot tell
//! the relay's own loopback connections (to a local proxy, say) from an
//! application's, so they would loop.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const net = Io.net;

const log = std.log.scoped(.macos);

pub const anchor = "com.apple/zigproxy";

/// Whose connections are intercepted.
pub const Who = union(enum) {
    /// Every user's but this one's (the relay's own).
    all_but: u32,
    /// Only this user's, by name or number.
    user: []const u8,

    /// A user as pf can be given it: a name or number, and nothing that
    /// could end the rule.
    pub fn valid(name: []const u8) bool {
        if (name.len == 0 or name.len > 255 or name[0] == '-') return false;
        for (name) |c| if (!(std.ascii.isAlphanumeric(c) or c == '_' or c == '.' or c == '-')) return false;
        return true;
    }
};

/// The anchor's rules for a relay on `relay_port` (IPv4, and IPv6 if
/// `relay_v6`). Without an IPv6 relay, IPv6 TCP is refused rather than
/// let past it.
pub fn writeRules(w: *Io.Writer, relay_port: u16, relay_v6: bool, who: Who) Io.Writer.Error!void {
    var user_buf: [16]u8 = undefined;
    const user = switch (who) {
        .all_but => |uid| std.fmt.bufPrint(&user_buf, "!= {d}", .{uid}) catch unreachable,
        .user => |name| name,
    };
    try w.print("rdr pass on lo0 inet proto tcp from any to ! 127.0.0.0/8 -> 127.0.0.1 port {d}\n", .{relay_port});
    if (relay_v6) try w.print("rdr pass on lo0 inet6 proto tcp from any to ! ::1 -> ::1 port {d}\n", .{relay_port});
    try w.print("pass out on ! lo0 route-to (lo0 127.0.0.1) inet proto tcp from any to any user {s} keep state\n", .{user});
    if (relay_v6)
        try w.print("pass out on ! lo0 route-to (lo0 ::1) inet6 proto tcp from any to any user {s} keep state\n", .{user})
    else
        try w.print("block return out quick on ! lo0 inet6 proto tcp from any to any user {s}\n", .{user});
}

/// pf as this program uses it: its rules loaded, and /dev/pf open to ask
/// where connections were going.
pub const Pf = struct {
    dev: Io.File,
    /// pf's reference for our enabling it, released at the end.
    token: Token,

    const Token = struct {
        buf: [20]u8 = undefined,
        len: usize = 0,
    };

    pub const Error = error{ PfUnavailable, PfRefused };

    pub fn start(io: Io, gpa: std.mem.Allocator, relay_port: u16, relay_v6: bool, who: Who) Error!Pf {
        const dev = Io.Dir.openFileAbsolute(io, "/dev/pf", .{ .mode = .read_write }) catch |err| {
            log.err("cannot open /dev/pf ({t}); run as root", .{err});
            return error.PfUnavailable;
        };
        errdefer dev.close(io);
        warnIfAnchorsUnused(io, gpa);
        var rules_buf: [1024]u8 = undefined;
        var w: Io.Writer = .fixed(&rules_buf);
        writeRules(&w, relay_port, relay_v6, who) catch unreachable;
        if (!pfctl(io, &.{ "-a", anchor, "-f", "-" }, w.buffered())) {
            log.err("pfctl would not load the rules into the anchor " ++ anchor, .{});
            return error.PfRefused;
        }
        errdefer flush(io);
        const token = enable(io, gpa) orelse {
            log.err("pfctl would not enable pf", .{});
            return error.PfRefused;
        };
        return .{ .dev = dev, .token = token };
    }

    /// Takes our rules out and releases our hold on pf; connections it
    /// redirected are cut.
    pub fn stop(p: *Pf, io: Io) void {
        flush(io);
        if (!pfctl(io, &.{ "-X", p.token.buf[0..p.token.len] }, null))
            log.warn("could not release pf (token {s}); disable it with: pfctl -X {s}", .{ p.token.buf[0..p.token.len], p.token.buf[0..p.token.len] });
        p.dev.close(io);
    }

    /// Where the connection that reached the relay at `relay` from `peer`
    /// was going, or null if pf redirected no such connection.
    pub fn originalDestination(p: *const Pf, peer: net.IpAddress, relay: net.IpAddress) ?net.IpAddress {
        var q: Natlook = std.mem.zeroes(Natlook);
        q.proto = std.posix.IPPROTO.TCP;
        q.direction = pf_out;
        switch (peer) {
            .ip4 => |a| {
                q.af = std.posix.AF.INET;
                q.saddr[0..4].* = a.bytes;
                q.daddr[0..4].* = relay.ip4.bytes;
            },
            .ip6 => |a| {
                q.af = std.posix.AF.INET6;
                q.saddr = a.bytes;
                q.daddr = relay.ip6.bytes;
            },
        }
        q.sxport.port = std.mem.nativeToBig(u16, peer.getPort());
        q.dxport.port = std.mem.nativeToBig(u16, relay.getPort());
        if (ioctl(p.dev.handle, diocnatlook, &q) != 0) return null;
        const port = std.mem.bigToNative(u16, q.rdxport.port);
        return switch (peer) {
            .ip4 => .{ .ip4 = .{ .bytes = q.rdaddr[0..4].*, .port = port } },
            .ip6 => .{ .ip6 = .{ .bytes = q.rdaddr, .port = port } },
        };
    }
};

/// `struct pfioc_natlook` of xnu's bsd/net/pfvar.h (not in the SDK).
const Natlook = extern struct {
    saddr: [16]u8,
    daddr: [16]u8,
    rsaddr: [16]u8,
    rdaddr: [16]u8,
    sxport: Xport,
    dxport: Xport,
    rsxport: Xport,
    rdxport: Xport,
    af: u8,
    proto: u8,
    proto_variant: u8,
    direction: u8,

    /// `union pf_state_xport`: a port in network order, or more.
    const Xport = extern union { port: u16, spi: u32 };
};

const pf_out = 2;

/// _IOWR('D', 23, struct pfioc_natlook).
const diocnatlook: c_ulong = 0xc0000000 | (@as(c_ulong, @sizeOf(Natlook) & 0x1fff) << 16) | ('D' << 8) | 23;

/// Declared as Darwin has it: the request is an unsigned long, and the
/// call variadic (which on arm64 passes the argument on the stack).
const ioctl = @extern(*const fn (fd: c_int, request: c_ulong, ...) callconv(.c) c_int, .{ .name = "ioctl" });

/// Whether `pfctl args…` succeeded, with `input` on its standard input.
fn pfctl(io: Io, args: []const []const u8, input: ?[]const u8) bool {
    var argv_buf: [8][]const u8 = undefined;
    argv_buf[0] = "/sbin/pfctl";
    @memcpy(argv_buf[1..][0..args.len], args);
    var child = std.process.spawn(io, .{
        .argv = argv_buf[0 .. args.len + 1],
        .stdin = if (input == null) .ignore else .pipe,
        .stdout = .ignore,
        .stderr = .ignore,
    }) catch return false;
    if (input) |text| {
        child.stdin.?.writeStreamingAll(io, text) catch {};
        child.stdin.?.close(io);
        child.stdin = null;
    }
    const term = child.wait(io) catch return false;
    return term == .exited and term.exited == 0;
}

fn flush(io: Io) void {
    if (!pfctl(io, &.{ "-a", anchor, "-F", "all" }, null))
        log.warn("could not remove the rules in the pf anchor " ++ anchor ++ "; remove them with: pfctl -a " ++ anchor ++ " -F all", .{});
}

/// Enables pf by reference ("pfctl -E"), giving the token to release.
fn enable(io: Io, gpa: std.mem.Allocator) ?Pf.Token {
    const ran = std.process.run(gpa, io, .{ .argv = &.{ "/sbin/pfctl", "-E" } }) catch return null;
    defer gpa.free(ran.stdout);
    defer gpa.free(ran.stderr);
    if (ran.term != .exited or ran.term.exited != 0) return null;
    return parseToken(ran.stderr) orelse parseToken(ran.stdout);
}

/// The number on pfctl's "Token : 1234…" line.
fn parseToken(text: []const u8) ?Pf.Token {
    var lines = std.mem.tokenizeAny(u8, text, "\r\n");
    while (lines.next()) |line| {
        const rest = std.mem.trimStart(u8, line, " \t");
        if (!std.mem.startsWith(u8, rest, "Token")) continue;
        const colon = std.mem.indexOfScalar(u8, rest, ':') orelse continue;
        const digits = std.mem.trim(u8, rest[colon + 1 ..], " \t");
        var t: Pf.Token = .{};
        if (digits.len == 0 or digits.len > t.buf.len) continue;
        for (digits) |c| {
            if (!std.ascii.isDigit(c)) break;
        } else {
            @memcpy(t.buf[0..digits.len], digits);
            t.len = digits.len;
            return t;
        }
    }
    return null;
}

/// The anchor counts only if the main ruleset evaluates "com.apple/*", as
/// the system's /etc/pf.conf does; a ruleset of the user's may not.
fn warnIfAnchorsUnused(io: Io, gpa: std.mem.Allocator) void {
    const ran = std.process.run(gpa, io, .{ .argv = &.{ "/sbin/pfctl", "-s", "nat" } }) catch return;
    defer gpa.free(ran.stdout);
    defer gpa.free(ran.stderr);
    if (std.mem.indexOf(u8, ran.stdout, "rdr-anchor \"com.apple/*\"") == null)
        log.warn("pf's ruleset does not evaluate the anchors under com.apple/, so connections will not be redirected; " ++
            "load the system's ruleset with: pfctl -f /etc/pf.conf", .{});
}

test "the rules redirect every user's TCP but the relay's own, and never loopback" {
    var buf: [1024]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    try writeRules(&w, 24010, true, .{ .all_but = 0 });
    try std.testing.expectEqualStrings(
        \\rdr pass on lo0 inet proto tcp from any to ! 127.0.0.0/8 -> 127.0.0.1 port 24010
        \\rdr pass on lo0 inet6 proto tcp from any to ! ::1 -> ::1 port 24010
        \\pass out on ! lo0 route-to (lo0 127.0.0.1) inet proto tcp from any to any user != 0 keep state
        \\pass out on ! lo0 route-to (lo0 ::1) inet6 proto tcp from any to any user != 0 keep state
        \\
    , w.buffered());
}

test "without an IPv6 relay, IPv6 TCP is refused, not let past it" {
    var buf: [1024]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    try writeRules(&w, 24010, false, .{ .user = "alice" });
    try std.testing.expectEqualStrings(
        \\rdr pass on lo0 inet proto tcp from any to ! 127.0.0.0/8 -> 127.0.0.1 port 24010
        \\pass out on ! lo0 route-to (lo0 127.0.0.1) inet proto tcp from any to any user alice keep state
        \\block return out quick on ! lo0 inet6 proto tcp from any to any user alice
        \\
    , w.buffered());
}

test "a scope is a user name or number, and nothing more" {
    for ([_][]const u8{ "alice", "501", "_www", "first.last", "a-b" }) |name| try std.testing.expect(Who.valid(name));
    for ([_][]const u8{ "", "-x", "a b", "a\nrdr", "a}", "a#", "{ 0 }" }) |name| try std.testing.expect(!Who.valid(name));
}

test "DIOCNATLOOK is the request xnu defines" {
    try std.testing.expectEqual(84, @sizeOf(Natlook));
    try std.testing.expectEqual(@as(c_ulong, 0xc0544417), diocnatlook);
}

test "pf's token is read from what pfctl -E prints" {
    const t = parseToken("No ALTQ support in kernel\nALTQ related functions disabled\npf enabled\nToken : 13563201473542561079\n").?;
    try std.testing.expectEqualStrings("13563201473542561079", t.buf[0..t.len]);
    try std.testing.expectEqual(null, parseToken("pf enabled\n"));
    try std.testing.expectEqual(null, parseToken("Token : 12x\n"));
}
