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
//!
//! A run that is killed cannot remove its rule, so each rule is named for
//! the process and port it serves, and every start sweeps away those whose
//! process no longer listens on their port. Rules of running instances,
//! and anything not named exactly like ours, are left alone.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const owners = @import("owners.zig");

const log = std.log.scoped(.windows);

/// One of our rules: the relay port it opens and the process it is for.
pub const Rule = struct {
    pid: u32,
    port: u16,

    const prefix = "zigproxy-relay-";

    /// The rule for this process's relay, added. Null if it could not be
    /// added: interception goes on without it.
    pub fn add(io: Io, relay_port: u16) ?Rule {
        const r: Rule = .{ .pid = std.os.windows.GetCurrentProcessId(), .port = relay_port };
        var exe_buf: [std.fs.max_path_bytes]u8 = undefined;
        const exe = exe_buf[0 .. std.process.executablePath(io, &exe_buf) catch return null];
        // Only a process that had our id before us can have left this one.
        const name: Arg = .name(r);
        _ = netsh(io, &.{ "delete", "rule", name.slice() });
        var program_buf: [std.fs.max_path_bytes + 8]u8 = undefined;
        const program = std.fmt.bufPrint(&program_buf, "program={s}", .{exe}) catch return null;
        var port_buf: [16]u8 = undefined;
        const port = std.fmt.bufPrint(&port_buf, "localport={d}", .{relay_port}) catch unreachable;
        if (!netsh(io, &.{ "add", "rule", name.slice(), "dir=in", "action=allow", "protocol=TCP", port, program, "profile=any" })) {
            log.warn("could not allow TCP port {d} through Windows Firewall; connections to other machines may time out", .{relay_port});
            return null;
        }
        return r;
    }

    /// Whether the rule is gone; if not, says how to remove it by hand.
    pub fn remove(r: Rule, io: Io) bool {
        const name: Arg = .name(r);
        if (netsh(io, &.{ "delete", "rule", name.slice() }) or !r.exists(io)) return true;
        log.warn("could not remove the Windows Firewall rule {f}; to remove it: netsh advfirewall firewall delete rule name={f}", .{ r, r });
        return false;
    }

    /// Whether the rule is in place.
    pub fn exists(r: Rule, io: Io) bool {
        const name: Arg = .name(r);
        return netsh(io, &.{ "show", "rule", name.slice() });
    }

    pub fn format(r: Rule, w: *Io.Writer) Io.Writer.Error!void {
        try w.print(prefix ++ "{d}-{d}", .{ r.pid, r.port });
    }

    /// The rule a name stands for, if it is exactly one of ours.
    pub fn parse(name: []const u8) ?Rule {
        if (!std.mem.startsWith(u8, name, prefix)) return null;
        var parts = std.mem.splitScalar(u8, name[prefix.len..], '-');
        const r: Rule = .{
            .pid = std.fmt.parseUnsigned(u32, parts.next().?, 10) catch return null,
            .port = std.fmt.parseUnsigned(u16, parts.next() orelse return null, 10) catch return null,
        };
        // One spelling per rule: "...-007-80" or "...-7-80-1" is not ours.
        var buf: [Arg.capacity]u8 = undefined;
        const canonical = std.fmt.bufPrint(&buf, "{f}", .{r}) catch unreachable;
        return if (std.mem.eql(u8, canonical, name)) r else null;
    }

    /// A `name=` argument for netsh.
    const Arg = struct {
        buf: [capacity]u8,
        len: usize,

        const capacity = "name=".len + prefix.len + 10 + 1 + 5;

        fn name(r: Rule) Arg {
            var a: Arg = undefined;
            a.len = (std.fmt.bufPrint(&a.buf, "name={f}", .{r}) catch unreachable).len;
            return a;
        }

        fn slice(a: *const Arg) []const u8 {
            return a.buf[0..a.len];
        }
    };
};

/// Every rule of ours in place, running instances' and leftovers alike.
pub fn list(gpa: Allocator, io: Io) ![]Rule {
    const shown = try std.process.run(gpa, io, .{
        .argv = &.{ "netsh.exe", "advfirewall", "firewall", "show", "rule", "name=all", "dir=in" },
        .create_no_window = true,
    });
    defer gpa.free(shown.stdout);
    defer gpa.free(shown.stderr);
    if (shown.term != .exited or shown.term.exited != 0) return error.NetshFailed;
    return parseListing(gpa, shown.stdout);
}

/// The labels netsh prints are translated, but rule names are not: ours
/// are found as whole words, wherever they stand.
fn parseListing(gpa: Allocator, listing: []const u8) Allocator.Error![]Rule {
    var rules: std.ArrayList(Rule) = .empty;
    errdefer rules.deinit(gpa);
    var words = std.mem.tokenizeAny(u8, listing, " \t\r\n");
    while (words.next()) |word| {
        const r = Rule.parse(word) orelse continue;
        for (rules.items) |seen| {
            if (std.meta.eql(seen, r)) break;
        } else try rules.append(gpa, r);
    }
    return rules.toOwnedSlice(gpa);
}

/// Removes the rules left by runs that were killed or crashed: those whose
/// process no longer listens on their port. Each failure is logged with
/// how to finish the job by hand.
pub fn sweep(gpa: Allocator, io: Io) void {
    const rules = list(gpa, io) catch |err| {
        log.warn("could not list Windows Firewall rules ({t}), so any left by a run that was killed stay; " ++
            "they are named " ++ Rule.prefix ++ "<pid>-<port>, and one whose process is gone can be removed with: " ++
            "netsh advfirewall firewall delete rule name=<name>", .{err});
        return;
    };
    defer gpa.free(rules);
    var table: owners.Table = .{ .gpa = gpa };
    defer table.deinit();
    for (rules) |r| {
        const live = table.listening(r.pid, r.port) orelse {
            log.warn("could not read the TCP table, so Windows Firewall rules left by earlier runs stay", .{});
            return;
        };
        if (!live and r.remove(io)) log.info("removed the Windows Firewall rule {f}, left by a run that did not stop cleanly", .{r});
    }
}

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

test "only names exactly like ours are ours" {
    const t = std.testing;
    try t.expectEqual(Rule{ .pid = 4242, .port = 24010 }, Rule.parse("zigproxy-relay-4242-24010").?);
    for ([_][]const u8{
        "zigproxy-relay-4242",       "zigproxy-relay-4242-24010-1", "zigproxy-relay-04242-24010",
        "zigproxy-relay-4242-70000", "zigproxy-relay-mine",         "zigproxy-relay--1-2",
        "Zigproxy-relay-1-2",        "my-zigproxy-relay-1-2",       "zigproxy-relay-+1-2",
    }) |name| try t.expectEqual(null, Rule.parse(name));
}

test "rules are found in a listing whatever its labels say" {
    const listing =
        \\
        \\Nom de la règle:                      zigproxy-relay-10-24010
        \\----------------------------------------------------------------------
        \\Activé:                               Oui
        \\
        \\Rule Name:                            zigproxy-relay-mine
        \\Rule Name:                            zigproxy-relay-11-24020
        \\Rule Name:                            zigproxy-relay-10-24010
        \\
    ;
    const rules = try parseListing(std.testing.allocator, listing);
    defer std.testing.allocator.free(rules);
    try std.testing.expectEqualSlices(Rule, &.{ .{ .pid = 10, .port = 24010 }, .{ .pid = 11, .port = 24020 } }, rules);
}
