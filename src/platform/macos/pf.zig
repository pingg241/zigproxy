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
//! keeps the pf tokens not yet released, its own among them. A run that
//! was killed, or could not clean up, loses the lock with its process, and
//! the next run clears the anchor and releases what is owed before it loads
//! its own rules. It refuses to start if the anchor cannot be cleared, if
//! the claim cannot be read, or if no room is left in it to note its own
//! token: nothing owed is ever forgotten.
//!
//! pf tells sockets apart by their owner's user, not by process. So the
//! relay's own connections are told from the rest by user: every user's
//! are intercepted but the relay's own, or only those of one user (the
//! scope). Connections to the host itself are never intercepted: `rdr`
//! cannot tell the relay's own (to a local proxy, say) from an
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
    /// Owes, among others, pf's reference for our enabling it.
    claim: Claim,

    pub const Error = Claim.Error || error{ PfUnavailable, PfRefused, AnchorsUnused };

    pub fn start(io: Io, gpa: std.mem.Allocator, relay_port: u16, relay_v6: bool, who: Who) Error!Pf {
        const dev = Io.Dir.openFileAbsolute(io, "/dev/pf", .{ .mode = .read_write }) catch |err| {
            log.err("cannot open /dev/pf ({t}); run as root", .{err});
            return error.PfUnavailable;
        };
        errdefer dev.close(io);
        var claim = Claim.take(io, Claim.path) catch |err| {
            switch (err) {
                error.AlreadyRunning => log.err("another run of zigproxy holds pf ({s})", .{Claim.path}),
                error.ClaimFailed => log.err("cannot create {s}", .{Claim.path}),
                error.ClaimUnreadable => log.err("cannot read {s}; release the pf tokens it lists with pfctl -X <token>, then remove it", .{Claim.path}),
            }
            return err;
        };
        errdefer claim.release(io);
        // Whatever is in the anchor now was left by a run that was killed,
        // and redirects to nothing.
        if (!flush(io)) return error.PfRefused;
        claim.settle(Pfctl{ .io = io });
        if (claim.owed.full()) {
            log.err("pf still holds {d} tokens that could not be released (listed in {s}); release them with pfctl -X <token>", .{ Claim.Owed.max, Claim.path });
            return error.PfRefused;
        }
        try checkAnchors(io, gpa);
        var rules_buf: [1024]u8 = undefined;
        var w: Io.Writer = .fixed(&rules_buf);
        writeRules(&w, relay_port, relay_v6, who) catch unreachable;
        if (!pfctl(io, &.{ "-a", anchor, "-f", "-" }, w.buffered())) {
            log.err("pfctl would not load the rules into the anchor " ++ anchor, .{});
            return error.PfRefused;
        }
        errdefer _ = flush(io);
        const token = enable(io, gpa) orelse {
            log.err("pfctl would not enable pf", .{});
            return error.PfRefused;
        };
        claim.owe(io, token);
        return .{ .dev = dev, .claim = claim };
    }

    /// Takes our rules out and releases our hold on pf; connections it
    /// redirected are cut. What fails is left for the next run.
    pub fn stop(p: *Pf, io: Io) void {
        _ = flush(io);
        p.claim.settle(Pfctl{ .io = io });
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
/// with the process however it ends. The file keeps the tokens owed to pf,
/// one per line: what a run that ended without cleaning up still holds, or
/// what releasing failed for. The system empties /var/run when it starts,
/// as pf forgets its tokens.
pub const Claim = struct {
    file: Io.File,
    owed: Owed,

    pub const path = "/var/run/zigproxy.pf";
    pub const Error = error{ AlreadyRunning, ClaimFailed, ClaimUnreadable };

    pub const Owed = struct {
        tokens: [max]Token = undefined,
        len: usize = 0,

        /// More than any run leaves: one token each, and only when pf
        /// refuses to take it back. A run that finds it full after
        /// settling refuses to start rather than forget one.
        pub const max = 8;
        /// The longest file that can hold `max` tokens.
        const max_bytes = max * (@as(Token, .{}).buf.len + 1);

        /// The tokens in `text`, or null if anything else is there or
        /// there are too many: the file is not ours to guess at.
        pub fn parse(text: []const u8) ?Owed {
            var o: Owed = .{};
            var words = std.mem.tokenizeAny(u8, text, " \t\r\n");
            while (words.next()) |w| o.add(Token.of(w) orelse return null) catch return null;
            return o;
        }

        pub fn add(o: *Owed, t: Token) error{Full}!void {
            if (o.full()) return error.Full;
            o.tokens[o.len] = t;
            o.len += 1;
        }

        pub fn full(o: *const Owed) bool {
            return o.len == max;
        }

        pub fn slice(o: *const Owed) []const Token {
            return o.tokens[0..o.len];
        }
    };

    /// Takes the claim at `at`, with what earlier runs left owed.
    pub fn take(io: Io, at: []const u8) Error!Claim {
        const file = Io.Dir.createFileAbsolute(io, at, .{ .read = true, .truncate = false, .lock = .exclusive, .lock_nonblocking = true }) catch |err|
            return if (err == error.WouldBlock) error.AlreadyRunning else error.ClaimFailed;
        errdefer file.close(io);
        var buf: [Owed.max_bytes + 1]u8 = undefined;
        const n = file.readPositionalAll(io, &buf, 0) catch return error.ClaimUnreadable;
        const owed = (if (n <= Owed.max_bytes) Owed.parse(buf[0..n]) else null) orelse return error.ClaimUnreadable;
        return .{ .file = file, .owed = owed };
    }

    /// Notes `token` as owed, in the file at once: a run killed from now on
    /// leaves it for the next. There must be room for it.
    pub fn owe(c: *Claim, io: Io, token: Token) void {
        c.owed.add(token) catch unreachable;
        c.save(io) catch log.warn("could not note pf's token in {s}; if this run is killed, release it with: pfctl -X {s}", .{ path, token.slice() });
    }

    /// Releases every token owed by way of `pf` (with a `release(Token)
    /// bool`); those that fail stay owed.
    pub fn settle(c: *Claim, pf: anytype) void {
        var kept: Owed = .{};
        for (c.owed.slice()) |t| if (!pf.release(t)) kept.add(t) catch unreachable;
        c.owed = kept;
    }

    /// Writes what is still owed and lets go of the lock.
    pub fn release(c: *Claim, io: Io) void {
        c.save(io) catch log.warn("could not update {s}", .{path});
        c.file.close(io);
    }

    fn save(c: *const Claim, io: Io) !void {
        var buf: [Owed.max_bytes]u8 = undefined;
        var w: Io.Writer = .fixed(&buf);
        for (c.owed.slice()) |t| w.print("{s}\n", .{t.slice()}) catch unreachable;
        try c.file.setLength(io, 0);
        try c.file.writePositionalAll(io, w.buffered(), 0);
    }
};

/// pf as `pfctl` changes it.
const Pfctl = struct {
    io: Io,

    pub fn release(p: Pfctl, t: Token) bool {
        if (pfctl(p.io, &.{ "-X", t.slice() }, null)) return true;
        // A token pf no longer holds (gone with a restart of pf, say) is
        // settled too; only pf's own word for it counts.
        var buf: [16 * 1024]u8 = undefined;
        var fba: std.heap.FixedBufferAllocator = .init(&buf);
        if (std.process.run(fba.allocator(), p.io, .{ .argv = &.{ "/sbin/pfctl", "-s", "References" } })) |ran| {
            if (ran.term == .exited and ran.term.exited == 0 and !holds(ran.stdout, t)) {
                log.info("pf no longer holds token {s}", .{t.slice()});
                return true;
            }
        } else |_| {}
        log.warn("could not release pf (token {s}); the next run tries again, or release it with: pfctl -X {s}", .{ t.slice(), t.slice() });
        return false;
    }
};

/// Whether `listing` (of pf's references) has `t` as a number of its own.
fn holds(listing: []const u8, t: Token) bool {
    var i: usize = 0;
    while (i < listing.len) {
        const start = i;
        while (i < listing.len and std.ascii.isDigit(listing[i])) i += 1;
        if (std.mem.eql(u8, listing[start..i], t.slice())) return true;
        i += @intFromBool(i == start);
    }
    return false;
}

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

/// Empties the anchor; the next run tries again if this fails.
fn flush(io: Io) bool {
    if (pfctl(io, &.{ "-a", anchor, "-F", "all" }, null)) return true;
    log.err("could not remove the rules in the pf anchor " ++ anchor ++ "; remove them with: pfctl -a " ++ anchor ++ " -F all", .{});
    return false;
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

test "one run holds the claim; the next finds what a crash left owed" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const dir = dir_buf[0..try tmp.dir.realPath(io, &dir_buf)];
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const at = try std.fmt.bufPrint(&path_buf, "{s}/claim", .{dir});
    const all = Fake{ .refuse = "" };

    // A clean run: a second claim is refused while it runs, and the next
    // after it finds nothing owed.
    var first = try Claim.take(io, at);
    try std.testing.expectEqual(0, first.owed.len);
    first.owe(io, Token.of("42").?);
    try std.testing.expectError(error.AlreadyRunning, Claim.take(io, at));
    first.settle(all);
    first.release(io);
    var second = try Claim.take(io, at);
    try std.testing.expectEqual(0, second.owed.len);

    // A run that is killed lets go of the lock but not of its token.
    second.owe(io, Token.of("13563201473542561079").?);
    second.file.close(io);
    var third = try Claim.take(io, at);
    defer third.release(io);
    try std.testing.expectEqualStrings("13563201473542561079", third.owed.slice()[0].slice());
}

test "a token that cannot be released stays owed, and is tried again" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const dir = dir_buf[0..try tmp.dir.realPath(io, &dir_buf)];
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const at = try std.fmt.bufPrint(&path_buf, "{s}/claim", .{dir});

    var run = try Claim.take(io, at);
    run.owe(io, Token.of("7").?);
    run.owe(io, Token.of("8").?);
    run.settle(Fake{ .refuse = "7" }); // pf would not release 7
    run.release(io);

    var next = try Claim.take(io, at);
    try std.testing.expectEqual(1, next.owed.len);
    try std.testing.expectEqualStrings("7", next.owed.slice()[0].slice());
    next.settle(Fake{ .refuse = "" });
    next.release(io);
    var last = try Claim.take(io, at);
    defer last.release(io);
    try std.testing.expectEqual(0, last.owed.len);
}

test "what is owed is bounded, and a full or garbled claim is refused, not forgotten" {
    var o = Claim.Owed.parse("1 2\n3\n").?;
    try std.testing.expectEqual(3, o.len);
    while (!o.full()) try o.add(Token.of("9").?);
    try std.testing.expectError(error.Full, o.add(Token.of("10").?));
    try std.testing.expectEqualStrings("1", o.slice()[0].slice()); // nothing dropped
    try std.testing.expectEqual(@as(?Claim.Owed, null), Claim.Owed.parse("1 2 x 3\n"));
    try std.testing.expectEqual(@as(?Claim.Owed, null), Claim.Owed.parse("1 2 3 4 5 6 7 8 9\n"));

    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "claim", .data = "17\nnot a token\n" });
    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const dir = dir_buf[0..try tmp.dir.realPath(io, &dir_buf)];
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const at = try std.fmt.bufPrint(&path_buf, "{s}/claim", .{dir});
    try std.testing.expectError(error.ClaimUnreadable, Claim.take(io, at));
    try std.testing.expectError(error.ClaimUnreadable, Claim.take(io, at)); // the lock went with it
}

test "a token counts as held only as a whole number in pf's listing" {
    const listing = "TOKEN                 TIMESTAMP   PROCESS\n13563201473542561079  1733550000  zigproxy/412\n";
    try std.testing.expect(holds(listing, Token.of("13563201473542561079").?));
    try std.testing.expect(!holds(listing, Token.of("1356320147354256107").?));
    try std.testing.expect(!holds(listing, Token.of("41").?));
    try std.testing.expect(holds(listing, Token.of("412").?));
    try std.testing.expect(!holds("", Token.of("7").?));
}

/// pf, as far as releasing tokens goes: every one but `refuse`.
const Fake = struct {
    refuse: []const u8,

    pub fn release(f: Fake, t: Token) bool {
        return !std.mem.eql(u8, t.slice(), f.refuse);
    }
};
