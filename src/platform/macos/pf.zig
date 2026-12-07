//! pf, the packet filter, as macOS interception uses it.
//!
//! An outgoing TCP connection is sent round through the loopback interface
//! (`route-to`), where `rdr` points it at the relay; the relay then asks pf
//! where it was going (DIOCNATLOOK). The rules live in an anchor under
//! "com.apple/", which the system's own ruleset evaluates, so the user's
//! ruleset is never touched, and pf is enabled by reference: it is left as
//! it was found when the rules go.
//!
//! Unlike the other platforms' interception, pf's rules outlive the
//! process. So one run at a time holds a claim: a locked file that also
//! keeps its pf token. A run that was killed loses the lock with its
//! process, and the next run clears its rules and releases its token
//! before it loads its own.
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
    // Only what route-to sent here: connections to the host's own addresses
    // reach lo0 anyway, from every user, the relay included.
    try w.writeAll("no rdr on lo0 inet proto tcp from any to (self)\n");
    try w.print("rdr pass on lo0 inet proto tcp from any to ! 127.0.0.0/8 -> 127.0.0.1 port {d}\n", .{relay_port});
    if (relay_v6) {
        try w.writeAll("no rdr on lo0 inet6 proto tcp from any to (self)\n");
        try w.print("rdr pass on lo0 inet6 proto tcp from any to ! ::1 -> ::1 port {d}\n", .{relay_port});
    }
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
    claim: Claim,
    /// pf's reference for our enabling it, released at the end.
    token: Token,

    pub const Error = Claim.Error || error{ PfUnavailable, PfRefused, AnchorsUnused };

    pub fn start(io: Io, gpa: std.mem.Allocator, relay_port: u16, relay_v6: bool, who: Who) Error!Pf {
        const dev = Io.Dir.openFileAbsolute(io, "/dev/pf", .{ .mode = .read_write }) catch |err| {
            log.err("cannot open /dev/pf ({t}); run as root", .{err});
            return error.PfUnavailable;
        };
        errdefer dev.close(io);
        var leftover: ?Token = null;
        var claim = Claim.take(io, Claim.path, &leftover) catch |err| {
            switch (err) {
                error.AlreadyRunning => log.err("another run of zigproxy holds pf ({s})", .{Claim.path}),
                error.ClaimFailed => log.err("cannot create {s}", .{Claim.path}),
            }
            return err;
        };
        errdefer claim.release(io);
        // Whatever is in the anchor now was left by a run that was killed.
        flush(io);
        if (leftover) |t| {
            log.info("cleared pf after a run that did not stop cleanly", .{});
            release(io, t);
        }
        try checkAnchors(io, gpa);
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
        claim.record(io, token);
        return .{ .dev = dev, .claim = claim, .token = token };
    }

    /// Takes our rules out and releases our hold on pf; connections it
    /// redirected are cut.
    pub fn stop(p: *Pf, io: Io) void {
        flush(io);
        release(io, p.token);
        p.claim.release(io);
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

/// pf's reference count for one `pfctl -E`: a number, kept as its digits.
pub const Token = struct {
    buf: [20]u8 = undefined,
    len: usize = 0,

    pub fn of(digits: []const u8) ?Token {
        var t: Token = .{};
        if (digits.len == 0 or digits.len > t.buf.len) return null;
        for (digits) |c| if (!std.ascii.isDigit(c)) return null;
        @memcpy(t.buf[0..digits.len], digits);
        t.len = digits.len;
        return t;
    }

    pub fn slice(t: *const Token) []const u8 {
        return t.buf[0..t.len];
    }
};

/// One run at a time: an exclusive lock on a file, which the system drops
/// with the process however it ends. The file keeps the run's token, so a
/// run that finds one there knows the last run did not stop cleanly.
pub const Claim = struct {
    file: Io.File,

    pub const path = "/var/run/zigproxy.pf";
    pub const Error = error{ AlreadyRunning, ClaimFailed };

    /// Takes the claim at `at`; `leftover` is set to the token a run that
    /// ended without releasing left behind, if any.
    pub fn take(io: Io, at: []const u8, leftover: *?Token) Error!Claim {
        const file = Io.Dir.createFileAbsolute(io, at, .{ .read = true, .truncate = false, .lock = .exclusive, .lock_nonblocking = true }) catch |err|
            return if (err == error.WouldBlock) error.AlreadyRunning else error.ClaimFailed;
        var buf: [20]u8 = undefined;
        const n = file.readPositionalAll(io, &buf, 0) catch 0;
        leftover.* = Token.of(buf[0..n]);
        return .{ .file = file };
    }

    /// Keeps `token` (or nothing) in the file.
    pub fn record(c: Claim, io: Io, token: ?Token) void {
        c.file.setLength(io, 0) catch {};
        if (token) |t| c.file.writePositionalAll(io, t.slice(), 0) catch
            log.warn("could not note pf's token in {s}; if this run is killed, release it with: pfctl -X {s}", .{ path, t.slice() });
    }

    /// A clean end: nothing left behind, and the lock let go.
    pub fn release(c: Claim, io: Io) void {
        c.record(io, null);
        c.file.close(io);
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

fn release(io: Io, t: Token) void {
    if (!pfctl(io, &.{ "-X", t.slice() }, null))
        log.warn("could not release pf (token {s}); release it with: pfctl -X {s}", .{ t.slice(), t.slice() });
}

/// Enables pf by reference ("pfctl -E"), giving the token to release.
fn enable(io: Io, gpa: std.mem.Allocator) ?Token {
    const ran = std.process.run(gpa, io, .{ .argv = &.{ "/sbin/pfctl", "-E" } }) catch return null;
    defer gpa.free(ran.stdout);
    defer gpa.free(ran.stderr);
    if (ran.term != .exited or ran.term.exited != 0) return null;
    return parseToken(ran.stderr) orelse parseToken(ran.stdout);
}

/// The number on pfctl's "Token : 1234…" line.
fn parseToken(text: []const u8) ?Token {
    var lines = std.mem.tokenizeAny(u8, text, "\r\n");
    while (lines.next()) |line| {
        const rest = std.mem.trimStart(u8, line, " \t");
        if (!std.mem.startsWith(u8, rest, "Token")) continue;
        const colon = std.mem.indexOfScalar(u8, rest, ':') orelse continue;
        if (Token.of(std.mem.trim(u8, rest[colon + 1 ..], " \t"))) |t| return t;
    }
    return null;
}

/// Our rules count only if the main ruleset evaluates the anchors under
/// "com.apple/", for redirection and for filtering, as the system's own
/// /etc/pf.conf does. A ruleset of the user's may not; changing it is
/// theirs to do, so a run without both refuses to start rather than
/// claim to intercept.
fn checkAnchors(io: Io, gpa: std.mem.Allocator) error{AnchorsUnused}!void {
    const needs = [_]struct { show: []const u8, line: []const u8 }{
        .{ .show = "nat", .line = "rdr-anchor \"com.apple/*\"" },
        .{ .show = "rules", .line = "anchor \"com.apple/*\"" },
    };
    for (needs) |n| {
        const ran = std.process.run(gpa, io, .{ .argv = &.{ "/sbin/pfctl", "-s", n.show } }) catch null;
        const listed = if (ran) |r| r.term == .exited and r.term.exited == 0 and evaluates(r.stdout, n.line) else false;
        if (ran) |r| {
            gpa.free(r.stdout);
            gpa.free(r.stderr);
        }
        if (!listed) {
            log.err("pf's ruleset has no `{s}`, so connections would not be redirected; an administrator has to add " ++
                "`rdr-anchor \"com.apple/*\"` and `anchor \"com.apple/*\"` to it, as macOS's own /etc/pf.conf has", .{n.line});
            return error.AnchorsUnused;
        }
    }
}

/// Whether a `pfctl -s` listing has a rule that starts with `rule`.
fn evaluates(listing: []const u8, rule: []const u8) bool {
    var lines = std.mem.tokenizeAny(u8, listing, "\r\n");
    while (lines.next()) |line| {
        const rest = std.mem.trimStart(u8, line, " \t");
        if (std.mem.startsWith(u8, rest, rule) and (rest.len == rule.len or rest[rule.len] == ' ')) return true;
    }
    return false;
}

test "the rules redirect every user's TCP but the relay's own, and never to the host itself" {
    var buf: [1024]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    try writeRules(&w, 24010, true, .{ .all_but = 0 });
    try std.testing.expectEqualStrings(
        \\no rdr on lo0 inet proto tcp from any to (self)
        \\rdr pass on lo0 inet proto tcp from any to ! 127.0.0.0/8 -> 127.0.0.1 port 24010
        \\no rdr on lo0 inet6 proto tcp from any to (self)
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
        \\no rdr on lo0 inet proto tcp from any to (self)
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
    try std.testing.expectEqualStrings("13563201473542561079", t.slice());
    try std.testing.expectEqual(null, parseToken("pf enabled\n"));
    try std.testing.expectEqual(null, parseToken("Token : 12x\n"));
}

test "the anchors count only where the main ruleset names them" {
    const rules =
        \\scrub-anchor "com.apple/*" all fragment reassemble
        \\anchor "com.apple/*" all
        \\
    ;
    try std.testing.expect(evaluates(rules, "anchor \"com.apple/*\""));
    try std.testing.expect(!evaluates(rules, "rdr-anchor \"com.apple/*\""));
    try std.testing.expect(evaluates("nat-anchor \"com.apple/*\" all\nrdr-anchor \"com.apple/*\" all\n", "rdr-anchor \"com.apple/*\""));
    try std.testing.expect(!evaluates("anchor \"com.apple/*x\" all\n", "anchor \"com.apple/*\""));
    try std.testing.expect(!evaluates("", "anchor \"com.apple/*\""));
}

test "one run holds the claim; the next after a crash finds its token" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const dir = dir_buf[0..try tmp.dir.realPath(io, &dir_buf)];
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const at = try std.fmt.bufPrint(&path_buf, "{s}/claim", .{dir});

    // A clean run: a second claim is refused while it runs, and the next
    // after it finds nothing to clear.
    var leftover: ?Token = null;
    const first = try Claim.take(io, at, &leftover);
    try std.testing.expectEqual(null, leftover);
    first.record(io, Token.of("42").?);
    try std.testing.expectError(error.AlreadyRunning, Claim.take(io, at, &leftover));
    first.release(io);
    const second = try Claim.take(io, at, &leftover);
    try std.testing.expectEqual(null, leftover);

    // A run that is killed lets go of the lock but not of its token.
    second.record(io, Token.of("13563201473542561079").?);
    second.file.close(io);
    const third = try Claim.take(io, at, &leftover);
    defer third.release(io);
    try std.testing.expectEqualStrings("13563201473542561079", leftover.?.slice());
}
