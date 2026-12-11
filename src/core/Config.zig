//! A complete, validated routing configuration: proxies, rules and relay
//! settings. Built once from JSON and never mutated, so any number of threads
//! can read it while a new one is being prepared.

const Config = @This();

const std = @import("std");
const Allocator = std.mem.Allocator;
const rule = @import("rule.zig");
const pattern = @import("pattern.zig");

pub const Rule = rule.Rule;
pub const Flow = rule.Flow;

arena: std.heap.ArenaAllocator,
enabled: bool,
proxies: []const Proxy,
rules: []const Rule,
relay: Relay,
/// What happens to UDP that a rule sends to a proxy unable to carry it.
udp_fallback: UdpFallback,
/// The JSON this configuration was read from, as written.
source: []const u8 = "",

/// How to let UDP a proxy cannot carry go direct, for warnings about it.
pub const udp_direct_hint = "If it should go direct instead, set \"udp_fallback\": \"direct\", " ++
    "or add a rule above it with \"protocol\": \"udp\" and \"action\": \"direct\".";

/// `block` by default: a rule asked for a proxy, so the flow is not sent
/// around it unless the configuration says so (`direct`, as ProxyBridge).
pub const UdpFallback = enum { block, direct };

pub const Endpoint = struct {
    kind: Kind,
    host: []const u8,
    port: u16,
    auth: ?Auth = null,

    pub const Kind = enum { socks5, http };
    pub const Auth = struct { username: []const u8, password: []const u8 };
};

/// A proxy is a chain of one or more hops; a plain proxy is a chain of one.
pub const Proxy = struct {
    id: u32,
    name: []const u8,
    hops: []const Endpoint,
    /// Send the host name the application resolved, so the proxy resolves it.
    send_domain: bool = true,

    pub const max_hops = 6;

    /// UDP can only be tunnelled through a single SOCKS5 proxy.
    pub fn carriesUdp(p: Proxy) bool {
        return p.hops.len == 1 and p.hops[0].kind == .socks5;
    }
};

pub const Relay = struct {
    tcp_port: u16 = 24010,
    handshake_timeout_ms: u32 = 10_000,
    tcp_idle_timeout_s: u32 = 300,
    udp_idle_timeout_s: u32 = 60,
    /// UDP flows carried at once; new ones beyond this are dropped.
    udp_max_sessions: u32 = 256,
};

pub const Verdict = union(enum) {
    direct,
    block,
    proxy: *const Proxy,
};

pub const Decision = struct {
    verdict: Verdict,
    /// Index of the deciding rule; null when no rule matched.
    rule: ?usize = null,
    /// The rule asked for a proxy that cannot carry this UDP flow, and
    /// `verdict` is the configured fallback instead.
    fallback: bool = false,
};

pub fn deinit(c: *Config) void {
    c.arena.deinit();
    c.* = undefined;
}

pub fn decide(c: *const Config, f: Flow) Decision {
    if (!c.enabled) return .{ .verdict = .direct };
    const index = rule.firstMatch(c.rules, f) orelse return .{ .verdict = .direct };
    return .{
        .rule = index,
        .verdict = switch (c.rules[index].action) {
            .direct => .direct,
            .block => .block,
            .proxy => |i| if (f.transport == .udp and !c.proxies[i].carriesUdp()) return .{
                .rule = index,
                .fallback = true,
                .verdict = switch (c.udp_fallback) {
                    .direct => .direct,
                    .block => .block,
                },
            } else .{ .proxy = &c.proxies[i] },
        },
    };
}

/// Whether rule `i` sends UDP to a proxy that cannot carry it, so that the
/// UDP it matches gets `udp_fallback` instead.
pub fn fallsBackForUdp(c: *const Config, i: usize) bool {
    const r = c.rules[i];
    if (!r.enabled or !r.protocol.covers(.udp)) return false;
    return switch (r.action) {
        .proxy => |p| !c.proxies[p].carriesUdp(),
        else => false,
    };
}

/// Whether any rule matches on host names, so DNS answers must be observed.
pub fn usesNames(c: *const Config) bool {
    for (c.rules) |r| if (r.enabled and r.usesNames()) return true;
    return false;
}

/// Whether any rule takes loopback destinations, so they must be intercepted.
pub fn usesLoopback(c: *const Config) bool {
    if (!c.enabled) return false;
    for (c.rules) |r| if (r.enabled and r.localhost) return true;
    return false;
}

// ---------------------------------------------------------------- loading ---

/// Explains why `parse` failed.
pub const Diagnostic = struct {
    buf: [256]u8 = undefined,
    len: usize = 0,

    pub fn message(d: *const Diagnostic) []const u8 {
        return d.buf[0..d.len];
    }

    fn set(d: *Diagnostic, comptime fmt: []const u8, args: anytype) void {
        d.len = if (std.fmt.bufPrint(&d.buf, fmt, args)) |m| m.len else |_| d.buf.len;
    }
};

pub const ParseError = error{ InvalidConfig, OutOfMemory };

/// The JSON document, field for field.
const Spec = struct {
    enabled: bool = true,
    default_proxy: ?u32 = null,
    proxies: []const ProxySpec = &.{},
    rules: []const RuleSpec = &.{},
    relay: Relay = .{},
    udp_fallback: UdpFallback = .block,

    const ProxySpec = struct {
        id: u32,
        name: []const u8 = "",
        type: enum { socks5, http, chain },
        host: []const u8 = "",
        port: u16 = 0,
        username: ?[]const u8 = null,
        password: ?[]const u8 = null,
        send_domain: bool = true,
        /// Chain only: proxy ids, first hop first.
        hops: []const u32 = &.{},
    };

    const RuleSpec = struct {
        enabled: bool = true,
        processes: []const []const u8 = &.{},
        hosts: []const []const u8 = &.{},
        ports: []const []const u8 = &.{},
        protocol: rule.Protocol = .both,
        action: std.meta.Tag(rule.Action),
        proxy: ?u32 = null,
        localhost: bool = false,
    };
};

pub fn parse(gpa: Allocator, json: []const u8, diag: *Diagnostic) ParseError!Config {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    errdefer arena.deinit();
    const a = arena.allocator();

    const spec = std.json.parseFromSliceLeaky(Spec, a, json, .{
        .ignore_unknown_fields = true,
        // The configuration outlives the text it was read from.
        .allocate = .alloc_always,
    }) catch |err| {
        diag.set("invalid JSON: {t}", .{err});
        return error.InvalidConfig;
    };

    const proxies = try compileProxies(a, spec.proxies, diag);
    const default_proxy: ?u32 = if (spec.default_proxy) |id|
        indexOf(proxies, id) orelse return fail(diag, "default_proxy {d} does not exist", .{id})
    else if (proxies.len > 0) 0 else null;
    const rules = try compileRules(a, proxies, default_proxy, spec.rules, diag);
    const source = try a.dupe(u8, json);
    // The arena is copied last: a copy taken before the final allocation
    // would not know the buffers that allocation added, and deinit would
    // never free them.
    return .{
        .arena = arena,
        .enabled = spec.enabled,
        .proxies = proxies,
        .rules = rules,
        .relay = spec.relay,
        .udp_fallback = spec.udp_fallback,
        .source = source,
    };
}

fn indexOf(proxies: []const Proxy, id: u32) ?u32 {
    for (proxies, 0..) |p, i| if (p.id == id) return @intCast(i);
    return null;
}

fn fail(diag: *Diagnostic, comptime fmt: []const u8, args: anytype) error{InvalidConfig} {
    diag.set(fmt, args);
    return error.InvalidConfig;
}

fn compileProxies(a: Allocator, specs: []const Spec.ProxySpec, diag: *Diagnostic) ParseError![]Proxy {
    const proxies = try a.alloc(Proxy, specs.len);
    // Plain proxies first, so chains can copy their hops.
    for (specs, proxies, 0..) |s, *p, i| {
        if (s.id == 0) return fail(diag, "proxy ids start at 1", .{});
        for (specs[0..i]) |other| if (other.id == s.id)
            return fail(diag, "proxy id {d} is used twice", .{s.id});
        p.* = .{ .id = s.id, .name = s.name, .send_domain = s.send_domain, .hops = &.{} };
        const kind: Endpoint.Kind = switch (s.type) {
            .socks5 => .socks5,
            .http => .http,
            .chain => continue,
        };
        if (s.host.len == 0 or s.port == 0) return fail(diag, "proxy {d} needs a host and a port", .{s.id});
        const auth: ?Endpoint.Auth = if (s.username) |u| .{ .username = u, .password = s.password orelse "" } else null;
        if (auth) |au| if (au.username.len > 255 or au.password.len > 255)
            return fail(diag, "proxy {d}: username and password are limited to 255 bytes", .{s.id});
        p.hops = try a.dupe(Endpoint, &.{.{ .kind = kind, .host = s.host, .port = s.port, .auth = auth }});
    }
    for (specs, proxies) |s, *p| {
        if (s.type != .chain) continue;
        if (s.hops.len < 2 or s.hops.len > Proxy.max_hops)
            return fail(diag, "chain {d} needs 2 to {d} hops", .{ s.id, Proxy.max_hops });
        const hops = try a.alloc(Endpoint, s.hops.len);
        for (s.hops, hops) |id, *hop| {
            const i = for (specs, 0..) |o, i| {
                if (o.id == id) break i;
            } else return fail(diag, "chain {d}: proxy {d} does not exist", .{ s.id, id });
            if (specs[i].type == .chain) return fail(diag, "chain {d}: hop {d} is itself a chain", .{ s.id, id });
            hop.* = proxies[i].hops[0];
        }
        p.hops = hops;
    }
    return proxies;
}

fn compileRules(a: Allocator, proxies: []const Proxy, default_proxy: ?u32, specs: []const Spec.RuleSpec, diag: *Diagnostic) ParseError![]Rule {
    const rules = try a.alloc(Rule, specs.len);
    for (specs, rules, 1..) |s, *r, n| {
        const hosts = try a.alloc(pattern.HostPattern, s.hosts.len);
        for (s.hosts, hosts) |text, *h| h.* = pattern.HostPattern.parse(text) catch
            return fail(diag, "rule {d}: invalid host \"{s}\"", .{ n, text });
        const ports = try a.alloc(pattern.PortRange, s.ports.len);
        for (s.ports, ports) |text, *p| p.* = pattern.PortRange.parse(text) catch
            return fail(diag, "rule {d}: invalid port \"{s}\"", .{ n, text });
        const action: rule.Action = switch (s.action) {
            .direct => .direct,
            .block => .block,
            .proxy => .{ .proxy = if (s.proxy) |id|
                indexOf(proxies, id) orelse return fail(diag, "rule {d}: proxy {d} does not exist", .{ n, id })
            else
                default_proxy orelse return fail(diag, "rule {d}: there is no proxy to use", .{n}) },
        };
        r.* = .{
            .enabled = s.enabled,
            .processes = s.processes,
            .hosts = hosts,
            .ports = ports,
            .protocol = s.protocol,
            .action = action,
            .localhost = s.localhost,
        };
    }
    return rules;
}

// ------------------------------------------------------------------ tests ---

const testing = std.testing;

const sample =
    \\{
    \\  "proxies": [
    \\    { "id": 1, "name": "socks", "type": "socks5", "host": "127.0.0.1", "port": 1080 },
    \\    { "id": 2, "name": "web", "type": "http", "host": "proxy.lan", "port": 3128,
    \\      "username": "u", "password": "p", "send_domain": false },
    \\    { "id": 3, "name": "both", "type": "chain", "hops": [2, 1] }
    \\  ],
    \\  "default_proxy": 1,
    \\  "rules": [
    \\    { "processes": ["blocked"], "action": "block" },
    \\    { "processes": ["curl"], "hosts": ["*.example.com"], "ports": ["443"], "action": "proxy", "proxy": 3 },
    \\    { "processes": ["curl"], "protocol": "tcp", "action": "proxy", "proxy": 2 },
    \\    { "processes": ["dig"], "protocol": "udp", "action": "proxy", "proxy": 2 },
    \\    { "processes": ["firefox"], "action": "proxy" }
    \\  ],
    \\  "relay": { "tcp_port": 30000, "udp_port": 24011 },
    \\  "future_option": true
    \\}
;

fn flow(exe: []const u8, transport: rule.Transport, host: ?[]const u8) Flow {
    return .{ .transport = transport, .dst = pattern.parseIp("93.184.216.34").?, .port = 443, .exe = exe, .host = host };
}

test "parse and decide" {
    var diag: Diagnostic = .{};
    var c = parse(testing.allocator, sample, &diag) catch |e| {
        std.debug.print("{s}\n", .{diag.message()});
        return e;
    };
    defer c.deinit();

    try testing.expectEqual(@as(u16, 30000), c.relay.tcp_port);
    // `udp_port` went away; configs that still have it load as before.
    try testing.expectEqual(@as(usize, 2), c.proxies[2].hops.len);
    try testing.expectEqualStrings("proxy.lan", c.proxies[2].hops[0].host);
    try testing.expect(c.usesNames());

    try testing.expectEqual(Verdict.block, c.decide(flow("/bin/blocked", .tcp, null)).verdict);
    try testing.expectEqual(@as(u32, 3), c.decide(flow("/bin/curl", .tcp, "www.example.com")).verdict.proxy.id);
    try testing.expectEqual(@as(u32, 2), c.decide(flow("/bin/curl", .tcp, null)).verdict.proxy.id);
    try testing.expectEqual(@as(u32, 1), c.decide(flow("/bin/firefox", .udp, null)).verdict.proxy.id);
    // An HTTP proxy cannot carry UDP: the fallback (block when not set)
    // applies, and the rule still decided.
    try testing.expectEqual(Decision{ .verdict = .block, .rule = 3, .fallback = true }, c.decide(flow("/bin/dig", .udp, null)));
    try testing.expectEqual(Decision{ .verdict = .direct }, c.decide(flow("/bin/other", .tcp, null)));
}

test "rules whose UDP falls back are known up front" {
    var diag: Diagnostic = .{};
    var c = try parse(testing.allocator,
        \\{"proxies": [{"id": 1, "type": "http", "host": "h", "port": 1},
        \\             {"id": 2, "type": "socks5", "host": "h", "port": 1}],
        \\ "rules": [{"action": "proxy", "proxy": 1},
        \\           {"protocol": "tcp", "action": "proxy", "proxy": 1},
        \\           {"action": "proxy", "proxy": 2},
        \\           {"action": "direct"}]}
    , &diag);
    defer c.deinit();
    for ([_]bool{ true, false, false, false }, 0..) |want, i| try testing.expectEqual(want, c.fallsBackForUdp(i));
}

test "udp_fallback applies only to UDP a proxy cannot carry" {
    const json =
        \\{{"udp_fallback": "{s}",
        \\ "proxies": [{{ "id": 5, "type": "http", "host": "h", "port": 1 }},
        \\             {{ "id": 6, "type": "socks5", "host": "h", "port": 1 }}],
        \\ "rules": [{{ "ports": ["53"], "action": "proxy", "proxy": 6 }},
        \\           {{ "ports": ["54"], "action": "direct" }},
        \\           {{ "action": "proxy" }}]}}
    ;
    for ([_]UdpFallback{ .block, .direct }) |mode| {
        var buf: [512]u8 = undefined;
        var diag: Diagnostic = .{};
        var c = try parse(testing.allocator, try std.fmt.bufPrint(&buf, json, .{@tagName(mode)}), &diag);
        defer c.deinit();
        var f = flow("x", .udp, null);
        const fallback: Verdict = switch (mode) {
            .block => .block,
            .direct => .direct,
        };
        try testing.expectEqual(Decision{ .verdict = fallback, .rule = 2, .fallback = true }, c.decide(f));
        f.port = 54; // an explicit rule is not a fallback
        try testing.expectEqual(Decision{ .verdict = .direct, .rule = 1 }, c.decide(f));
        f.port = 53; // SOCKS5 carries UDP
        try testing.expectEqual(Decision{ .verdict = .{ .proxy = &c.proxies[1] }, .rule = 0 }, c.decide(f));
        f.transport = .tcp;
        f.port = 80; // TCP is never a fallback
        try testing.expectEqual(Decision{ .verdict = .{ .proxy = &c.proxies[0] }, .rule = 2 }, c.decide(f));
    }
}

test "invalid configurations explain themselves" {
    const cases = [_]struct { []const u8, []const u8 }{
        .{ "{", "invalid JSON" },
        .{ "{\"proxies\":[{\"id\":1,\"type\":\"socks5\"}]}", "proxy 1 needs a host and a port" },
        .{ "{\"proxies\":[{\"id\":1,\"type\":\"chain\",\"hops\":[1]}]}", "chain 1 needs 2 to 6 hops" },
        .{ "{\"proxies\":[{\"id\":1,\"type\":\"chain\",\"hops\":[9,1]}]}", "chain 1: proxy 9 does not exist" },
        .{ "{\"rules\":[{\"action\":\"proxy\"}]}", "rule 1: there is no proxy to use" },
        .{ "{\"rules\":[{\"action\":\"block\",\"hosts\":[\"1.2.3.4/40\"]}]}", "rule 1: invalid host \"1.2.3.4/40\"" },
        .{ "{\"rules\":[{\"action\":\"block\",\"ports\":[\"0-x\"]}]}", "rule 1: invalid port \"0-x\"" },
        .{ "{\"default_proxy\":4}", "default_proxy 4 does not exist" },
        .{ "{\"rules\":[{\"action\":\"proxy\",\"proxy\":3}]}", "rule 1: proxy 3 does not exist" },
        .{ "{\"udp_fallback\":\"proxy\"}", "invalid JSON" },
        .{ "{\"proxies\":[{\"id\":2,\"type\":\"http\",\"host\":\"h\",\"port\":1},{\"id\":2,\"type\":\"http\",\"host\":\"h\",\"port\":1}]}", "proxy id 2 is used twice" },
    };
    for (cases) |case| {
        var diag: Diagnostic = .{};
        try testing.expectError(error.InvalidConfig, parse(testing.allocator, case[0], &diag));
        testing.expect(std.mem.startsWith(u8, diag.message(), case[1])) catch |e| {
            std.debug.print("got \"{s}\", want \"{s}\"\n", .{ diag.message(), case[1] });
            return e;
        };
    }
}

test "the configuration does not borrow from its text" {
    const json = try testing.allocator.dupe(u8, sample);
    var diag: Diagnostic = .{};
    var c = try parse(testing.allocator, json, &diag);
    defer c.deinit();
    @memset(json, 'x');
    testing.allocator.free(json);
    try testing.expectEqualStrings("proxy.lan", c.proxies[1].hops[0].host);
    try testing.expectEqualStrings("curl", c.rules[1].processes[0]);
    try testing.expect(!c.usesLoopback());
}

test "deinit frees everything parse allocated, however large the text" {
    // A long text makes the last allocations take buffers of their own,
    // which a stale copy of the arena would leak (the leak checker sees it).
    const text = try testing.allocator.alloc(u8, sample.len + 64 * 1024);
    defer testing.allocator.free(text);
    @memcpy(text[0..sample.len], sample);
    @memset(text[sample.len..], ' ');
    var diag: Diagnostic = .{};
    var c = try parse(testing.allocator, text, &diag);
    defer c.deinit();
    try testing.expectEqual(text.len, c.source.len);
}

test "disabled configuration sends everything direct" {
    var diag: Diagnostic = .{};
    var c = try parse(testing.allocator, "{\"enabled\":false,\"rules\":[{\"action\":\"block\"}]}", &diag);
    defer c.deinit();
    try testing.expectEqual(Verdict.direct, c.decide(flow("x", .tcp, null)).verdict);
}
