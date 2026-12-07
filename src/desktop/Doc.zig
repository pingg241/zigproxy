//! The configuration as the desktop app edits it: the fields of the JSON
//! file, changeable, and written back in a fixed layout. Before it is saved
//! it is checked with the same parser zigproxy uses, so the app never writes
//! a file that zigproxy would refuse.

const Doc = @This();

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const core = @import("core");
const Config = core.Config;

/// Everything below lives here; edits allocate from it too.
arena: std.heap.ArenaAllocator,
enabled: bool = true,
default_proxy: ?u32 = null,
proxies: std.ArrayList(Proxy) = .empty,
rules: std.ArrayList(Rule) = .empty,
udp_fallback: Config.UdpFallback = .block,
relay: Config.Relay = .{},

pub const Kind = enum { socks5, http, chain };
pub const Protocol = core.rule.Protocol;
pub const Action = enum { proxy, direct, block };

pub const Proxy = struct {
    id: u32,
    name: []const u8 = "",
    type: Kind = .socks5,
    host: []const u8 = "",
    port: u16 = 0,
    username: ?[]const u8 = null,
    password: ?[]const u8 = null,
    send_domain: bool = true,
    /// Chain only: proxy ids, first hop first.
    hops: []const u32 = &.{},

    /// The name to show: the given one, or "#id".
    pub fn label(p: *const Proxy, buf: []u8) []const u8 {
        if (p.name.len > 0) return p.name;
        return std.fmt.bufPrint(buf, "#{d}", .{p.id}) catch "#";
    }
};

pub const Rule = struct {
    enabled: bool = true,
    processes: []const []const u8 = &.{},
    hosts: []const []const u8 = &.{},
    ports: []const []const u8 = &.{},
    protocol: Protocol = .both,
    action: Action = .proxy,
    /// Null: the default proxy.
    proxy: ?u32 = null,
    localhost: bool = false,
};

/// The file as read: the same fields, all optional.
const Spec = struct {
    enabled: bool = true,
    default_proxy: ?u32 = null,
    proxies: []const Proxy = &.{},
    rules: []const Rule = &.{},
    relay: Config.Relay = .{},
    udp_fallback: Config.UdpFallback = .block,
};

pub fn create(gpa: Allocator) Allocator.Error!*Doc {
    const d = try gpa.create(Doc);
    d.* = .{ .arena = .init(gpa) };
    return d;
}

pub fn destroy(d: *Doc) void {
    const gpa = d.arena.child_allocator;
    d.arena.deinit();
    gpa.destroy(d);
}

/// For edits: strings and lists put into the document come from here.
pub fn allocator(d: *Doc) Allocator {
    return d.arena.allocator();
}

/// Reads a configuration file's text. Fields the app does not know are
/// dropped when it is written back; zigproxy ignores them anyway.
pub fn load(gpa: Allocator, text: []const u8) error{ InvalidJson, OutOfMemory }!*Doc {
    const d = try create(gpa);
    errdefer d.destroy();
    const a = d.allocator();
    const trimmed = std.mem.trim(u8, text, " \t\r\n");
    const spec = if (trimmed.len == 0) Spec{} else std.json.parseFromSliceLeaky(Spec, a, trimmed, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    }) catch |err| return if (err == error.OutOfMemory) error.OutOfMemory else error.InvalidJson;
    d.enabled = spec.enabled;
    d.default_proxy = spec.default_proxy;
    d.relay = spec.relay;
    d.udp_fallback = spec.udp_fallback;
    try d.proxies.appendSlice(a, spec.proxies);
    try d.rules.appendSlice(a, spec.rules);
    return d;
}

// ---------------------------------------------------------------- queries ---

pub fn proxyById(d: *const Doc, id: u32) ?*Proxy {
    for (d.proxies.items) |*p| if (p.id == id) return p;
    return null;
}

/// The proxy a rule with no `proxy` uses: `default_proxy`, else the first.
pub fn defaultProxy(d: *const Doc) ?*Proxy {
    if (d.default_proxy) |id| return d.proxyById(id);
    if (d.proxies.items.len > 0) return &d.proxies.items[0];
    return null;
}

/// The proxy a rule sends its traffic to, if it is a proxy rule.
pub fn target(d: *const Doc, r: *const Rule) ?*Proxy {
    if (r.action != .proxy) return null;
    if (r.proxy) |id| return d.proxyById(id);
    return d.defaultProxy();
}

/// UDP can only be tunnelled through a single SOCKS5 proxy.
pub fn carriesUdp(p: *const Proxy) bool {
    return p.type == .socks5;
}

/// How many rules use a proxy, directly or as their default, and how many
/// chains include it.
pub fn uses(d: *const Doc, id: u32) struct { rules: usize, chains: usize } {
    var rules: usize = 0;
    for (d.rules.items) |*r| if (d.target(r)) |p| if (p.id == id) {
        rules += 1;
    };
    var chains: usize = 0;
    for (d.proxies.items) |p| for (p.hops) |h| if (h == id) {
        chains += 1;
        break;
    };
    return .{ .rules = rules, .chains = chains };
}

pub fn nextProxyId(d: *const Doc) u32 {
    var max: u32 = 0;
    for (d.proxies.items) |p| max = @max(max, p.id);
    return max + 1;
}

// ------------------------------------------------------------------ edits ---

pub fn moveRule(d: *Doc, i: usize, up: bool) void {
    const items = d.rules.items;
    if (up and i > 0) std.mem.swap(Rule, &items[i], &items[i - 1]);
    if (!up and i + 1 < items.len) std.mem.swap(Rule, &items[i], &items[i + 1]);
}

pub fn removeRule(d: *Doc, i: usize) void {
    _ = d.rules.orderedRemove(i);
}

/// Removes a proxy no rule or chain uses; returns false when one does.
pub fn removeProxy(d: *Doc, id: u32) bool {
    const u = d.uses(id);
    // A rule that only falls back to the first proxy would move to the next.
    if (u.rules > 0 or u.chains > 0) return false;
    for (d.proxies.items, 0..) |p, i| if (p.id == id) {
        _ = d.proxies.orderedRemove(i);
        if (d.default_proxy) |def| if (def == id) {
            d.default_proxy = null;
        };
        return true;
    };
    return false;
}

/// Splits a list the way people type it: by commas (also the full-width
/// one) and line breaks, without blanks.
pub fn splitList(a: Allocator, text: []const u8) Allocator.Error![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    var rest = text;
    while (rest.len > 0) {
        const comma = "\u{ff0c}";
        var end: usize = 0;
        var skip: usize = 0;
        while (end < rest.len) : (end += 1) {
            if (rest[end] == ',' or rest[end] == '\n' or rest[end] == '\r') {
                skip = 1;
                break;
            }
            if (std.mem.startsWith(u8, rest[end..], comma)) {
                skip = comma.len;
                break;
            }
        }
        const item = std.mem.trim(u8, rest[0..end], " \t");
        if (item.len > 0) try out.append(a, try a.dupe(u8, item));
        rest = rest[@min(rest.len, end + skip)..];
    }
    return out.toOwnedSlice(a);
}

/// The inverse of `splitList`, for showing a list in a text field.
pub fn joinList(a: Allocator, items: []const []const u8) Allocator.Error![]const u8 {
    return std.mem.join(a, ", ", items);
}

// ---------------------------------------------------------------- writing ---

/// Writes the document as JSON, in the layout the README uses.
pub fn write(d: *const Doc, w: *Io.Writer) Io.Writer.Error!void {
    try w.writeAll("{\n");
    if (!d.enabled) try w.writeAll("  \"enabled\": false,\n");
    try w.writeAll("  \"proxies\": [");
    for (d.proxies.items, 0..) |p, i| {
        try w.writeAll(if (i == 0) "\n    { " else ",\n    { ");
        try w.print("\"id\": {d}", .{p.id});
        if (p.name.len > 0) {
            try w.writeAll(", \"name\": ");
            try writeString(w, p.name);
        }
        try w.print(", \"type\": \"{t}\"", .{p.type});
        if (p.type == .chain) {
            try w.writeAll(", \"hops\": [");
            for (p.hops, 0..) |h, j| try w.print("{s}{d}", .{ if (j == 0) "" else ", ", h });
            try w.writeAll("]");
        } else {
            try w.writeAll(", \"host\": ");
            try writeString(w, p.host);
            try w.print(", \"port\": {d}", .{p.port});
            if (p.username) |u| {
                try w.writeAll(", \"username\": ");
                try writeString(w, u);
                try w.writeAll(", \"password\": ");
                try writeString(w, p.password orelse "");
            }
        }
        if (!p.send_domain) try w.writeAll(", \"send_domain\": false");
        try w.writeAll(" }");
    }
    try w.writeAll(if (d.proxies.items.len > 0) "\n  ],\n" else "],\n");
    if (d.default_proxy) |id| try w.print("  \"default_proxy\": {d},\n", .{id});
    try w.writeAll("  \"rules\": [");
    for (d.rules.items, 0..) |r, i| {
        try w.writeAll(if (i == 0) "\n    { " else ",\n    { ");
        var first = true;
        if (!r.enabled) {
            try w.writeAll("\"enabled\": false");
            first = false;
        }
        inline for (.{ "processes", "hosts", "ports" }) |name| {
            const list = @field(r, name);
            if (list.len > 0) {
                if (!first) try w.writeAll(", ");
                first = false;
                try w.writeAll("\"" ++ name ++ "\": [");
                for (list, 0..) |item, j| {
                    if (j > 0) try w.writeAll(", ");
                    try writeString(w, item);
                }
                try w.writeAll("]");
            }
        }
        if (!first) try w.writeAll(", ");
        if (r.protocol != .both) try w.print("\"protocol\": \"{t}\", ", .{r.protocol});
        if (r.localhost) try w.writeAll("\"localhost\": true, ");
        try w.print("\"action\": \"{t}\"", .{r.action});
        if (r.action == .proxy) if (r.proxy) |id| try w.print(", \"proxy\": {d}", .{id});
        try w.writeAll(" }");
    }
    try w.writeAll(if (d.rules.items.len > 0) "\n  ],\n" else "],\n");
    try w.print("  \"udp_fallback\": \"{t}\"", .{d.udp_fallback});
    const defaults: Config.Relay = .{};
    if (!std.meta.eql(d.relay, defaults)) {
        try w.writeAll(",\n  \"relay\": {");
        var first = true;
        const names = [_][]const u8{ "tcp_port", "handshake_timeout_ms", "tcp_idle_timeout_s", "udp_idle_timeout_s", "udp_max_sessions" };
        const now = [_]u32{ d.relay.tcp_port, d.relay.handshake_timeout_ms, d.relay.tcp_idle_timeout_s, d.relay.udp_idle_timeout_s, d.relay.udp_max_sessions };
        const was = [_]u32{ defaults.tcp_port, defaults.handshake_timeout_ms, defaults.tcp_idle_timeout_s, defaults.udp_idle_timeout_s, defaults.udp_max_sessions };
        for (names, now, was) |name, v, def| {
            if (v == def) continue;
            try w.print("{s} \"{s}\": {d}", .{ if (first) "" else ",", name, v });
            first = false;
        }
        try w.writeAll(" }");
    }
    try w.writeAll("\n}\n");
}

/// The document as JSON text, owned by the caller.
pub fn toJson(d: *const Doc, gpa: Allocator) Allocator.Error![]u8 {
    var out: Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    d.write(&out.writer) catch return error.OutOfMemory;
    return out.toOwnedSlice();
}

/// Checks the document as zigproxy would load it. Null means it is valid.
pub fn check(d: *const Doc, gpa: Allocator, diag: *Config.Diagnostic) Allocator.Error!bool {
    const text = try d.toJson(gpa);
    defer gpa.free(text);
    var config = Config.parse(gpa, text, diag) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidConfig => return false,
    };
    config.deinit();
    return true;
}

pub fn writeString(w: *Io.Writer, s: []const u8) Io.Writer.Error!void {
    try w.writeByte('"');
    for (s) |c| switch (c) {
        '"' => try w.writeAll("\\\""),
        '\\' => try w.writeAll("\\\\"),
        '\n' => try w.writeAll("\\n"),
        '\r' => try w.writeAll("\\r"),
        '\t' => try w.writeAll("\\t"),
        0...8, 11, 12, 14...0x1f => try w.print("\\u{x:0>4}", .{c}),
        else => try w.writeByte(c),
    };
    try w.writeByte('"');
}

// ------------------------------------------------------------------ tests ---

const testing = std.testing;

const sample =
    \\{
    \\  "proxies": [
    \\    { "id": 1, "name": "socks", "type": "socks5", "host": "127.0.0.1", "port": 1080 },
    \\    { "id": 2, "name": "office", "type": "http", "host": "proxy.lan", "port": 3128,
    \\      "username": "me", "password": "secret", "send_domain": false },
    \\    { "id": 3, "name": "both", "type": "chain", "hops": [2, 1] }
    \\  ],
    \\  "default_proxy": 1,
    \\  "rules": [
    \\    { "processes": ["telemetry*"], "action": "block" },
    \\    { "processes": ["curl"], "hosts": ["*.example.com", "10.0.0.0/8"], "ports": ["443", "8000-8999"], "protocol": "tcp",
    \\      "action": "proxy", "proxy": 3 },
    \\    { "processes": ["/opt/*/firefox"], "action": "proxy" },
    \\    { "enabled": false, "processes": ["dig"], "protocol": "udp", "localhost": true, "action": "direct" }
    \\  ],
    \\  "udp_fallback": "block",
    \\  "relay": { "tcp_port": 24010, "udp_max_sessions": 512 },
    \\  "future_option": true
    \\}
;

test "a configuration survives being read and written" {
    const d = try load(testing.allocator, sample);
    defer d.destroy();
    try testing.expectEqual(3, d.proxies.items.len);
    try testing.expectEqual(4, d.rules.items.len);
    try testing.expectEqual(Kind.chain, d.proxies.items[2].type);
    try testing.expectEqualSlices(u32, &.{ 2, 1 }, d.proxies.items[2].hops);
    try testing.expectEqual(3, d.target(&d.rules.items[1]).?.id);
    try testing.expectEqual(1, d.target(&d.rules.items[2]).?.id);
    try testing.expectEqual(null, d.target(&d.rules.items[0]));
    try testing.expectEqual(512, d.relay.udp_max_sessions);

    const text = try d.toJson(testing.allocator);
    defer testing.allocator.free(text);
    const again = try load(testing.allocator, text);
    defer again.destroy();
    const text2 = try again.toJson(testing.allocator);
    defer testing.allocator.free(text2);
    try testing.expectEqualStrings(text, text2);
    try testing.expect(std.mem.indexOf(u8, text, "future_option") == null);
    try testing.expect(std.mem.indexOf(u8, text, "\"relay\": { \"udp_max_sessions\": 512 }") != null);
    try testing.expect(std.mem.indexOf(u8, text, "{ \"enabled\": false, \"processes\": [\"dig\"], \"protocol\": \"udp\", \"localhost\": true, \"action\": \"direct\" }") != null);

    var diag: Config.Diagnostic = .{};
    try testing.expect(try again.check(testing.allocator, &diag));
}

test "an empty file is an empty configuration" {
    const d = try load(testing.allocator, " \n");
    defer d.destroy();
    try testing.expectEqual(0, d.rules.items.len);
    var diag: Config.Diagnostic = .{};
    try testing.expect(try d.check(testing.allocator, &diag));
    try testing.expectError(error.InvalidJson, load(testing.allocator, "{"));
}

test "edits keep the document valid, or say why not" {
    const d = try load(testing.allocator, sample);
    defer d.destroy();
    d.moveRule(0, false);
    try testing.expectEqualStrings("curl", d.rules.items[0].processes[0]);
    d.moveRule(0, true);
    try testing.expectEqualStrings("curl", d.rules.items[0].processes[0]);
    d.moveRule(1, true);
    try testing.expectEqualStrings("telemetry*", d.rules.items[0].processes[0]);

    // In use: by rule 2 directly, by the default, and by the chain.
    try testing.expect(!d.removeProxy(1));
    try testing.expect(!d.removeProxy(2));
    try testing.expectEqual(4, d.nextProxyId());

    d.rules.items[1].proxy = 99;
    var diag: Config.Diagnostic = .{};
    try testing.expect(!try d.check(testing.allocator, &diag));
    try testing.expectEqualStrings("rule 2: proxy 99 does not exist", diag.message());

    d.removeRule(1);
    try testing.expect(d.removeProxy(3));
    try testing.expect(try d.check(testing.allocator, &diag));
}

test "lists are split as typed" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const items = try splitList(a, " curl, firefox\u{ff0c}/opt/*/app ,\n,, git ");
    try testing.expectEqual(4, items.len);
    try testing.expectEqualStrings("curl", items[0]);
    try testing.expectEqualStrings("firefox", items[1]);
    try testing.expectEqualStrings("/opt/*/app", items[2]);
    try testing.expectEqualStrings("git", items[3]);
    try testing.expectEqualStrings("curl, firefox, /opt/*/app, git", try joinList(a, items));
    try testing.expectEqual(0, (try splitList(a, " , ")).len);
}
