//! Destination patterns of a rule: hosts (addresses, networks, ranges, octet
//! wildcards, host-name globs) and ports.
//!
//! Every address is normalised to a 128-bit integer, IPv4 as `::ffff:a.b.c.d`,
//! so a CIDR, an octet wildcard and an exact address are all one `(ip & mask)
//! == value` test, and a range is one `lo <= ip <= hi` test, for both families.

const std = @import("std");
const net = std.Io.net;
const glob = @import("glob.zig");

pub const Ip = u128;

const v4_mapped_prefix: Ip = 0xffff << 32;
const v4_mask: Ip = ~@as(Ip, 0xffff_ffff);

pub fn ipFromV4(bytes: [4]u8) Ip {
    return v4_mapped_prefix | std.mem.readInt(u32, &bytes, .big);
}

pub fn ipFromV6(bytes: [16]u8) Ip {
    return std.mem.readInt(u128, &bytes, .big);
}

pub fn ipFromAddress(addr: net.IpAddress) Ip {
    return switch (addr) {
        .ip4 => |a| ipFromV4(a.bytes),
        .ip6 => |a| ipFromV6(a.bytes),
    };
}

pub fn isV4(ip: Ip) bool {
    return ip & v4_mask == v4_mapped_prefix;
}

pub fn isLoopback(ip: Ip) bool {
    return ip == 1 or (isV4(ip) and @as(u32, @truncate(ip)) >> 24 == 127);
}

/// `{f}`-formats an `Ip` the way a person writes it (dotted quad for IPv4).
pub fn fmtIp(ip: Ip) IpFormatter {
    return .{ .ip = ip };
}

pub const IpFormatter = struct {
    ip: Ip,

    pub fn format(f: IpFormatter, w: *std.Io.Writer) std.Io.Writer.Error!void {
        var b: [16]u8 = undefined;
        std.mem.writeInt(u128, &b, f.ip, .big);
        if (isV4(f.ip)) return w.print("{d}.{d}.{d}.{d}", .{ b[12], b[13], b[14], b[15] });
        const u: net.Ip6Address.Unresolved = .{ .bytes = b, .interface_name = null };
        return u.format(w);
    }
};

/// The socket address for an `Ip` and port.
pub fn toAddress(ip: Ip, port: u16) net.IpAddress {
    var b: [16]u8 = undefined;
    std.mem.writeInt(u128, &b, ip, .big);
    if (isV4(ip)) return .{ .ip4 = .{ .bytes = b[12..16].*, .port = port } };
    return .{ .ip6 = .{ .bytes = b, .port = port } };
}

pub const HostPattern = union(enum) {
    any,
    /// Exact address, CIDR network or octet wildcard.
    masked: struct { value: Ip, mask: Ip },
    range: struct { lo: Ip, hi: Ip },
    /// Host-name glob, matched against the name the application resolved.
    name: []const u8,

    pub const ParseError = error{InvalidHost};

    /// `text` must outlive the pattern (host-name globs keep a reference).
    pub fn parse(text: []const u8) ParseError!HostPattern {
        if (std.mem.eql(u8, text, "*")) return .any;
        if (std.mem.indexOfScalar(u8, text, '/')) |slash| return parseCidr(text[0..slash], text[slash + 1 ..]);
        if (std.mem.indexOfScalar(u8, text, '-')) |dash| if (try parseRange(text[0..dash], text[dash + 1 ..])) |r| return r;
        if (parseOctetWildcard(text)) |p| return p;
        if (parseIp(text)) |ip| return .{ .masked = .{ .value = ip, .mask = ~@as(Ip, 0) } };
        return parseName(text);
    }

    pub fn matchesIp(p: HostPattern, ip: Ip) bool {
        return switch (p) {
            .any => true,
            .masked => |m| ip & m.mask == m.value,
            .range => |r| r.lo <= ip and ip <= r.hi,
            .name => false,
        };
    }

    pub fn matchesName(p: HostPattern, name: []const u8) bool {
        return switch (p) {
            .name => |n| glob.match(n, name, .insensitive),
            else => false,
        };
    }

    fn parseCidr(addr: []const u8, bits_text: []const u8) ParseError!HostPattern {
        const ip = parseIp(addr) orelse return error.InvalidHost;
        const max: u8 = if (isV4(ip)) 32 else 128;
        const bits = std.fmt.parseInt(u8, bits_text, 10) catch return error.InvalidHost;
        if (bits > max) return error.InvalidHost;
        const host_bits: u8 = max - bits;
        const mask: Ip = if (host_bits == 128) 0 else ~((@as(Ip, 1) << @intCast(host_bits)) - 1);
        return .{ .masked = .{ .value = ip & mask, .mask = mask } };
    }

    /// Null when the text is not two addresses (it may be a host name such as `my-host`).
    fn parseRange(lo_text: []const u8, hi_text: []const u8) ParseError!?HostPattern {
        const lo = parseIp(lo_text) orelse return null;
        const hi = parseIp(hi_text) orelse return null;
        if (lo > hi or isV4(lo) != isV4(hi)) return error.InvalidHost;
        return .{ .range = .{ .lo = lo, .hi = hi } };
    }

    /// `192.168.*.*`, `10.*.0.1`: each `*` octet is free.
    fn parseOctetWildcard(text: []const u8) ?HostPattern {
        if (std.mem.indexOfScalar(u8, text, '*') == null) return null;
        var value: u32 = 0;
        var mask: u32 = 0;
        var it = std.mem.splitScalar(u8, text, '.');
        var n: usize = 0;
        while (it.next()) |octet| : (n += 1) {
            if (n == 4) return null;
            value <<= 8;
            mask <<= 8;
            if (std.mem.eql(u8, octet, "*")) continue;
            value |= std.fmt.parseInt(u8, octet, 10) catch return null;
            mask |= 0xff;
        }
        if (n != 4) return null;
        return .{ .masked = .{ .value = v4_mapped_prefix | value, .mask = v4_mask | mask } };
    }

    /// A host name needs a letter or a wildcard, so a mistyped address is an
    /// error rather than a name that never matches.
    fn parseName(text: []const u8) ParseError!HostPattern {
        if (text.len == 0 or text.len > 253) return error.InvalidHost;
        var named = false;
        for (text) |c| switch (c) {
            'a'...'z', 'A'...'Z', '*', '?' => named = true,
            '0'...'9', '-', '.', '_' => {},
            else => return error.InvalidHost,
        };
        return if (named) .{ .name = text } else error.InvalidHost;
    }
};

/// Parses a bare IPv4 or IPv6 literal (no port, no brackets).
pub fn parseIp(text: []const u8) ?Ip {
    if (net.Ip4Address.parse(text, 0)) |a| return ipFromV4(a.bytes) else |_| {}
    if (net.Ip6Address.parse(text, 0)) |a| return ipFromV6(a.bytes) else |_| {}
    return null;
}

pub const PortRange = struct {
    lo: u16,
    hi: u16,

    pub const ParseError = error{InvalidPort};

    /// `"443"`, `"8000-9000"`, or `"*"` (every port).
    pub fn parse(text: []const u8) ParseError!PortRange {
        if (std.mem.eql(u8, text, "*")) return .{ .lo = 0, .hi = 65535 };
        if (std.mem.indexOfScalar(u8, text, '-')) |dash| {
            const r: PortRange = .{ .lo = try port(text[0..dash]), .hi = try port(text[dash + 1 ..]) };
            return if (r.lo <= r.hi) r else error.InvalidPort;
        }
        const p = try port(text);
        return .{ .lo = p, .hi = p };
    }

    pub fn contains(r: PortRange, p: u16) bool {
        return r.lo <= p and p <= r.hi;
    }

    fn port(text: []const u8) ParseError!u16 {
        return std.fmt.parseInt(u16, std.mem.trim(u8, text, " "), 10) catch error.InvalidPort;
    }
};

const testing = std.testing;

fn lit(text: []const u8) Ip {
    return parseIp(text).?;
}

test "addresses normalise to one space" {
    try testing.expect(isV4(lit("10.1.2.3")));
    try testing.expect(!isV4(lit("2001:db8::1")));
    try testing.expectEqual(lit("::ffff:10.1.2.3"), lit("10.1.2.3"));
    try testing.expect(isLoopback(lit("127.4.5.6")));
    try testing.expect(isLoopback(lit("::1")));
    try testing.expect(!isLoopback(lit("128.0.0.1")));
}

test "host patterns" {
    const cases = [_]struct { []const u8, []const u8, bool }{
        .{ "*", "8.8.8.8", true },
        .{ "10.0.0.0/8", "10.200.1.1", true },
        .{ "10.0.0.0/8", "11.0.0.1", false },
        .{ "0.0.0.0/0", "1.2.3.4", true },
        .{ "0.0.0.0/0", "2001:db8::1", false },
        .{ "2001:db8::/32", "2001:db8:ffff::1", true },
        .{ "::/0", "2001:db8::1", true },
        .{ "192.168.*.*", "192.168.40.7", true },
        .{ "192.168.*.*", "192.169.40.7", false },
        .{ "10.*.0.1", "10.99.0.1", true },
        .{ "10.*.0.1", "10.99.0.2", false },
        .{ "10.0.0.5-10.0.0.9", "10.0.0.7", true },
        .{ "10.0.0.5-10.0.0.9", "10.0.0.10", false },
        .{ "1.1.1.1", "1.1.1.1", true },
        .{ "2001:db8::1", "2001:db8::1", true },
    };
    for (cases) |c| {
        const p = try HostPattern.parse(c[0]);
        testing.expectEqual(c[2], p.matchesIp(lit(c[1]))) catch |e| {
            std.debug.print("pattern {s} vs {s}\n", .{ c[0], c[1] });
            return e;
        };
    }
}

test "host names and invalid hosts" {
    const p = try HostPattern.parse("*.Example.com");
    try testing.expect(p.matchesName("api.example.COM"));
    try testing.expect(!p.matchesIp(lit("1.2.3.4")));
    try testing.expect((try HostPattern.parse("my-host.lan")) == .name);
    for ([_][]const u8{ "", "10.0.0.0/33", "a b", "1.2.3.4/x", "10.0.0.9-10.0.0.1", "1.2.3", "300.1.1.1" }) |bad| {
        testing.expectError(error.InvalidHost, HostPattern.parse(bad)) catch |e| {
            std.debug.print("accepted {s}\n", .{bad});
            return e;
        };
    }
}

test "port ranges" {
    const r = try PortRange.parse("8000-9000");
    try testing.expect(r.contains(8000) and r.contains(9000) and !r.contains(9001));
    try testing.expect((try PortRange.parse("*")).contains(1));
    try testing.expectEqual(PortRange{ .lo = 443, .hi = 443 }, try PortRange.parse("443"));
    try testing.expectError(error.InvalidPort, PortRange.parse("70000"));
    try testing.expectError(error.InvalidPort, PortRange.parse("9-1"));
}

test "formatting round-trips" {
    var buf: [64]u8 = undefined;
    try testing.expectEqualStrings("10.1.2.3", try std.fmt.bufPrint(&buf, "{f}", .{fmtIp(lit("10.1.2.3"))}));
    try testing.expectEqualStrings("2001:db8::1", try std.fmt.bufPrint(&buf, "{f}", .{fmtIp(lit("2001:db8::1"))}));
    try testing.expectEqual(lit("10.1.2.3"), ipFromAddress(toAddress(lit("10.1.2.3"), 80)));
    try testing.expectEqual(@as(u16, 80), toAddress(lit("2001:db8::1"), 80).getPort());
}
