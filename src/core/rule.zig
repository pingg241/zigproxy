//! Routing rules: which application traffic goes through a proxy, goes
//! direct, or is blocked. Rules are checked in order; the first match wins.

const std = @import("std");
const builtin = @import("builtin");
const glob = @import("glob.zig");
const pattern = @import("pattern.zig");

pub const HostPattern = pattern.HostPattern;
pub const PortRange = pattern.PortRange;
pub const Ip = pattern.Ip;

pub const Transport = enum { tcp, udp };

pub const Protocol = enum {
    tcp,
    udp,
    both,

    pub fn covers(p: Protocol, t: Transport) bool {
        return p == .both or @backingInt(p) == @backingInt(t);
    }
};

/// What happens to matching traffic. `proxy` is an index into the
/// configuration's proxies, resolved when the configuration is loaded.
pub const Action = union(enum) {
    proxy: u32,
    direct,
    block,
};

/// File names compare the way the platform's file system does.
const path_case: glob.Case = switch (builtin.os.tag) {
    .windows, .macos => .insensitive,
    else => .sensitive,
};

/// One connection or UDP flow, as the interceptor saw it.
pub const Flow = struct {
    transport: Transport,
    dst: Ip,
    port: u16,
    /// Full path of the executable that opened the flow ("" if unknown).
    exe: []const u8 = "",
    /// Host name the application resolved to `dst`, if it was observed.
    host: ?[]const u8 = null,

    pub fn exeName(f: Flow) []const u8 {
        return fileName(f.exe);
    }
};

pub const Rule = struct {
    enabled: bool = true,
    /// Empty = every application.
    processes: []const []const u8 = &.{},
    /// Empty = every destination.
    hosts: []const HostPattern = &.{},
    /// Empty = every port.
    ports: []const PortRange = &.{},
    protocol: Protocol = .both,
    action: Action,
    /// The rule also takes loopback destinations. Without it loopback
    /// traffic never matches a rule and stays direct.
    localhost: bool = false,

    pub fn matches(r: Rule, f: Flow) bool {
        if (!r.enabled or !r.protocol.covers(f.transport)) return false;
        if (pattern.isLoopback(f.dst) and !r.localhost) return false;
        return r.matchesProcess(f) and r.matchesHost(f) and r.matchesPort(f.port);
    }

    fn matchesProcess(r: Rule, f: Flow) bool {
        if (r.processes.len == 0) return true;
        for (r.processes) |p| if (processMatches(p, f.exe)) return true;
        return false;
    }

    fn matchesHost(r: Rule, f: Flow) bool {
        if (r.hosts.len == 0) return true;
        for (r.hosts) |h| {
            if (h.matchesIp(f.dst)) return true;
            if (f.host) |name| if (h.matchesName(name)) return true;
        }
        return false;
    }

    fn matchesPort(r: Rule, port: u16) bool {
        if (r.ports.len == 0) return true;
        for (r.ports) |range| if (range.contains(port)) return true;
        return false;
    }

    /// Whether the rule depends on host names, so DNS answers must be observed.
    pub fn usesNames(r: Rule) bool {
        for (r.hosts) |h| if (h == .name) return true;
        return false;
    }
};

/// The first enabled rule that matches, by index.
/// Whether a process pattern names the executable at `exe`: a pattern with
/// a path separator is matched against the full path, any other against
/// the file name.
pub fn processMatches(p: []const u8, exe: []const u8) bool {
    const subject = if (std.mem.indexOfAny(u8, p, "/\\") != null) exe else fileName(exe);
    return glob.match(p, subject, path_case);
}

fn fileName(path: []const u8) []const u8 {
    const i = std.mem.lastIndexOfAny(u8, path, "/\\") orelse return path;
    return path[i + 1 ..];
}

pub fn firstMatch(rules: []const Rule, f: Flow) ?usize {
    for (rules, 0..) |r, i| if (r.matches(f)) return i;
    return null;
}

const testing = std.testing;

fn flow(exe: []const u8, dst: []const u8, port: u16, host: ?[]const u8) Flow {
    return .{ .transport = .tcp, .dst = pattern.parseIp(dst).?, .port = port, .exe = exe, .host = host };
}

test "process patterns match the file name or the full path" {
    const by_name: Rule = .{ .processes = &.{"cur?"}, .action = .direct };
    try testing.expect(by_name.matches(flow("/usr/bin/curl", "1.1.1.1", 80, null)));
    try testing.expect(by_name.matches(flow("C:\\Windows\\curl", "1.1.1.1", 80, null)));
    const by_path: Rule = .{ .processes = &.{"/opt/*/curl"}, .action = .direct };
    try testing.expect(by_path.matches(flow("/opt/x/curl", "1.1.1.1", 80, null)));
    try testing.expect(!by_path.matches(flow("/usr/bin/curl", "1.1.1.1", 80, null)));
}

test "hosts match by address or by resolved name" {
    const hosts = [_]HostPattern{ try .parse("10.0.0.0/8"), try .parse("*.example.com") };
    const r: Rule = .{ .hosts = &hosts, .ports = &.{.{ .lo = 443, .hi = 443 }}, .action = .block };
    try testing.expect(r.matches(flow("x", "10.9.9.9", 443, null)));
    try testing.expect(r.matches(flow("x", "93.184.216.34", 443, "www.example.com")));
    try testing.expect(!r.matches(flow("x", "93.184.216.34", 443, null)));
    try testing.expect(!r.matches(flow("x", "10.9.9.9", 80, null)));
    try testing.expect(r.usesNames());
}

test "loopback only matches rules that ask for it" {
    const any_block: Rule = .{ .action = .block };
    try testing.expect(!any_block.matches(flow("x", "127.0.0.1", 80, null)));
    const local_block: Rule = .{ .action = .block, .localhost = true };
    try testing.expect(local_block.matches(flow("x", "::1", 80, null)));
}

test "protocol, enabled flag and first match" {
    const rules = [_]Rule{
        .{ .protocol = .udp, .action = .block },
        .{ .enabled = false, .action = .block },
        .{ .action = .{ .proxy = 0 } },
    };
    try testing.expectEqual(@as(?usize, 2), firstMatch(&rules, flow("x", "1.2.3.4", 1, null)));
    try testing.expectEqual(@as(?usize, null), firstMatch(rules[0..2], flow("x", "1.2.3.4", 1, null)));
}
