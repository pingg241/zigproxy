//! Reflected connections reach the relay as inbound traffic on the
//! interface the application used. Windows Firewall lets loopback through
//! but drops the rest for a program it has no rule for (with no prompt
//! for a service, or on a network classed Public, as VPN adapters
//! usually are), and the application times out. So this program allows
//! itself inbound, as the user would by answering the firewall's prompt;
//! the packet filter already keeps out everything it did not reflect.

const std = @import("std");
const Io = std.Io;

const log = std.log.scoped(.windows);

/// Adds an inbound allow rule for this executable, one per path, unless
/// it exists. Best effort: interception goes on without it.
pub fn allowSelf(io: Io) void {
    var exe_buf: [std.fs.max_path_bytes]u8 = undefined;
    const exe = exe_buf[0 .. std.process.executablePath(io, &exe_buf) catch return];
    var name_buf: [32]u8 = undefined;
    const name = std.fmt.bufPrint(&name_buf, "name=zigproxy-relay-{x:0>8}", .{pathHash(exe)}) catch unreachable;
    if (netsh(io, &.{ "show", "rule", name })) return;
    var program_buf: [std.fs.max_path_bytes + 8]u8 = undefined;
    const program = std.fmt.bufPrint(&program_buf, "program={s}", .{exe}) catch return;
    if (netsh(io, &.{ "add", "rule", name, "dir=in", "action=allow", program, "enable=yes", "profile=any" }))
        log.info("Windows Firewall: allowed {s} to receive reflected connections", .{exe})
    else
        log.warn("could not add a Windows Firewall rule; if connections time out, allow {s} inbound on every network profile", .{exe});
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

/// Windows paths are case-insensitive: one rule per file, however spelled.
fn pathHash(path: []const u8) u32 {
    var h: std.hash.Fnv1a_32 = .init();
    for (path) |c| h.update(&.{std.ascii.toLower(c)});
    return h.final();
}
