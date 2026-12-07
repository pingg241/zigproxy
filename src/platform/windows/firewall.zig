//! Reflected connections reach the relay as inbound traffic on the
//! interface the application used. Windows Firewall lets loopback through
//! but, for a program it has no rule for, drops the rest whenever it
//! cannot ask (a service, or a network classed Public, as VPN adapters
//! usually are), and the application times out.
//!
//! So while interception runs, this program allows TCP to the relay's
//! port, for its own executable only. That opens nothing the packet filter
//! does not already close: it drops every packet for that port that this
//! program did not reflect. The rule is removed when interception stops.

const std = @import("std");
const Io = std.Io;

const log = std.log.scoped(.windows);

pub const Rule = struct {
    buf: [40]u8,
    len: u8,

    /// The `name=` argument naming this rule in netsh.
    fn arg(r: *const Rule) []const u8 {
        return r.buf[0..r.len];
    }

    /// Adds the rule, replacing one left behind under the same name.
    /// Null if it could not be added: interception goes on without it.
    pub fn add(io: Io, relay_port: u16) ?Rule {
        var exe_buf: [std.fs.max_path_bytes]u8 = undefined;
        const exe = exe_buf[0 .. std.process.executablePath(io, &exe_buf) catch return null];
        var r: Rule = undefined;
        // One per executable and port, however the path is spelled.
        r.len = @intCast((std.fmt.bufPrint(&r.buf, "name=zigproxy-relay-{x:0>8}-{d}", .{ pathHash(exe), relay_port }) catch unreachable).len);
        _ = netsh(io, &.{ "delete", "rule", r.arg() });
        var program_buf: [std.fs.max_path_bytes + 8]u8 = undefined;
        const program = std.fmt.bufPrint(&program_buf, "program={s}", .{exe}) catch return null;
        var port_buf: [16]u8 = undefined;
        const port = std.fmt.bufPrint(&port_buf, "localport={d}", .{relay_port}) catch unreachable;
        const args = .{ "add", "rule", r.arg(), "dir=in", "action=allow", "protocol=TCP", port, program, "profile=any" };
        if (!netsh(io, &args)) {
            log.warn("could not allow TCP port {d} through Windows Firewall; connections to other machines may time out", .{relay_port});
            return null;
        }
        return r;
    }

    pub fn remove(r: *const Rule, io: Io) void {
        if (!netsh(io, &.{ "delete", "rule", r.arg() }))
            log.warn("could not remove the Windows Firewall rule {s}", .{r.arg()[5..]});
    }

    /// Whether the rule is in place.
    pub fn exists(r: *const Rule, io: Io) bool {
        return netsh(io, &.{ "show", "rule", r.arg() });
    }
};

/// Whether `netsh advfirewall firewall <args>` succeeded.
fn netsh(io: Io, args: []const []const u8) bool {
    var argv_buf: [12][]const u8 = undefined;
    const argv = argv_buf[0 .. args.len + 3];
    argv[0..3].* = .{ "netsh.exe", "advfirewall", "firewall" };
    @memcpy(argv[3..], args);
    var child = std.process.spawn(io, .{
        .argv = argv,
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .ignore,
        .create_no_window = true,
    }) catch return false;
    const term = child.wait(io) catch return false;
    return term == .exited and term.exited == 0;
}

/// Windows paths are case-insensitive.
fn pathHash(path: []const u8) u32 {
    var h: std.hash.Fnv1a_32 = .init();
    for (path) |c| h.update(&.{std.ascii.toLower(c)});
    return h.final();
}
