//! Talks to a running zigproxy through its control interface on the
//! loopback address. Each call is one short HTTP/1.1 exchange; the server
//! closes the connection after answering.

const Client = @This();

const std = @import("std");
const Io = std.Io;
const net = Io.net;
const Allocator = std.mem.Allocator;

port: u16,
token: [32]u8,

/// What `GET /api/state` reports.
pub const State = struct {
    version: []const u8 = "",
    platform: []const u8 = "",
    redirect: []const u8 = "",
    scope: ?[]const u8 = null,
    relay_port: u16 = 0,
    config_path: []const u8 = "",
    started_ms: i64 = 0,
    now_ms: i64 = 0,
    generation: u64 = 0,
    enabled: bool = true,
    reload: struct { ok: bool = true, message: []const u8 = "" } = .{},
    totals: Totals = .{},
    /// One per rule, then one for traffic no rule matched.
    hits: []const u64 = &.{},
    /// Newest first.
    flows: []const Flow = &.{},

    pub const Totals = struct {
        proxy: u64 = 0,
        direct: u64 = 0,
        block: u64 = 0,
        sent: u64 = 0,
        received: u64 = 0,
    };

    pub const Verdict = enum { proxy, direct, block };

    pub const Flow = struct {
        id: u64 = 0,
        start_ms: i64 = 0,
        /// 0 while open.
        end_ms: i64 = 0,
        udp: bool = false,
        pid: u32 = 0,
        exe: []const u8 = "",
        dst: []const u8 = "",
        port: u16 = 0,
        host: []const u8 = "",
        /// -1 when no rule matched.
        rule: i32 = -1,
        verdict: Verdict = .direct,
        via: []const u8 = "",
        fallback: bool = false,
        failed: bool = false,
        sent: u64 = 0,
        received: u64 = 0,
    };
};

pub const Error = error{ Unreachable, BadResponse, Unauthorized, OutOfMemory };

pub const Response = struct {
    status: u16,
    body: []u8,
};

/// Sends one request; the caller frees the body.
pub fn call(c: *const Client, gpa: Allocator, io: Io, method: []const u8, path: []const u8, body: []const u8) Error!Response {
    const addr: net.IpAddress = .{ .ip4 = .loopback(c.port) };
    const conn = addr.connect(io, .{ .mode = .stream }) catch return error.Unreachable;
    defer conn.close(io);

    var out_buf: [1024]u8 = undefined;
    var writer = conn.writer(io, &out_buf);
    const w = &writer.interface;
    w.print("{s} {s} HTTP/1.1\r\nHost: 127.0.0.1:{d}\r\nAuthorization: Bearer {s}\r\nContent-Length: {d}\r\n", .{
        method, path, c.port, &c.token, body.len,
    }) catch return error.Unreachable;
    if (body.len > 0) w.writeAll("Content-Type: application/json\r\n") catch return error.Unreachable;
    w.writeAll("\r\n") catch return error.Unreachable;
    w.writeAll(body) catch return error.Unreachable;
    w.flush() catch return error.Unreachable;

    var in_buf: [16 * 1024]u8 = undefined;
    var reader = conn.reader(io, &in_buf);
    return readResponse(gpa, &reader.interface);
}

fn readResponse(gpa: Allocator, r: *Io.Reader) Error!Response {
    const status_line = r.takeDelimiterInclusive('\n') catch return error.BadResponse;
    if (status_line.len < 12 or !std.mem.startsWith(u8, status_line, "HTTP/1.")) return error.BadResponse;
    const status = std.fmt.parseInt(u16, status_line[9..12], 10) catch return error.BadResponse;
    var length: ?usize = null;
    while (true) {
        const line = r.takeDelimiterInclusive('\n') catch return error.BadResponse;
        const l = std.mem.trimEnd(u8, line, "\r\n");
        if (l.len == 0) break;
        const colon = std.mem.indexOfScalar(u8, l, ':') orelse continue;
        if (std.ascii.eqlIgnoreCase(l[0..colon], "content-length"))
            length = std.fmt.parseInt(usize, std.mem.trim(u8, l[colon + 1 ..], " \t"), 10) catch return error.BadResponse;
    }
    const n = length orelse return error.BadResponse;
    if (n > 64 << 20) return error.BadResponse;
    const body = try gpa.alloc(u8, n);
    errdefer gpa.free(body);
    r.readSliceAll(body) catch return error.BadResponse;
    if (status == 401) return error.Unauthorized;
    return .{ .status = status, .body = body };
}

/// The current state; deinit the result.
pub fn state(c: *const Client, gpa: Allocator, io: Io) Error!std.json.Parsed(State) {
    const res = try c.call(gpa, io, "GET", "/api/state", "");
    defer gpa.free(res.body);
    if (res.status != 200) return error.BadResponse;
    return std.json.parseFromSlice(State, gpa, res.body, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    }) catch |err| if (err == error.OutOfMemory) error.OutOfMemory else error.BadResponse;
}

/// Asks the program to re-read its configuration file.
pub fn reload(c: *const Client, gpa: Allocator, io: Io) Error!void {
    const res = try c.call(gpa, io, "POST", "/api/reload", "");
    gpa.free(res.body);
    if (res.status != 202) return error.BadResponse;
}

/// Asks the program to stop.
pub fn stop(c: *const Client, gpa: Allocator, io: Io) Error!void {
    const res = try c.call(gpa, io, "POST", "/api/stop", "");
    gpa.free(res.body);
    if (res.status != 202) return error.BadResponse;
}

// ------------------------------------------------------------------ tests ---

const testing = std.testing;

test "responses are read by their length" {
    var r: Io.Reader = .fixed("HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\ncontent-length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}");
    const res = try readResponse(testing.allocator, &r);
    defer testing.allocator.free(res.body);
    try testing.expectEqual(202, res.status);
    try testing.expectEqualStrings("{\"ok\":true}", res.body);

    var unauthorized: Io.Reader = .fixed("HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n");
    try testing.expectError(error.Unauthorized, readResponse(testing.allocator, &unauthorized));
    var garbage: Io.Reader = .fixed("SSH-2.0-OpenSSH\r\n\r\n");
    try testing.expectError(error.BadResponse, readResponse(testing.allocator, &garbage));
}

test "state documents parse, unknown fields and all" {
    const text =
        \\{"version":"0.2.0","platform":"windows","redirect":"WinDivert","scope":null,"relay_port":24010,
        \\ "config_path":"C:\\Users\\a\\zigproxy.json","started_ms":1000,"now_ms":61000,"generation":3,"enabled":true,
        \\ "reload":{"ok":false,"message":"rule 2: invalid port \"x\""},
        \\ "totals":{"proxy":5,"direct":2,"block":1,"sent":100,"received":2000},"hits":[4,0,3],
        \\ "flows":[{"id":7,"start_ms":2000,"end_ms":0,"udp":true,"pid":42,"exe":"firefox.exe","dst":"142.250.191.46",
        \\   "port":443,"host":"youtube.com","rule":1,"verdict":"proxy","via":"socks","fallback":false,"failed":false,
        \\   "sent":10,"received":20,"later":1}]}
    ;
    const parsed = try std.json.parseFromSlice(State, testing.allocator, text, .{ .ignore_unknown_fields = true, .allocate = .alloc_always });
    defer parsed.deinit();
    const s = parsed.value;
    try testing.expectEqualStrings("WinDivert", s.redirect);
    try testing.expect(!s.reload.ok);
    try testing.expectEqualStrings("rule 2: invalid port \"x\"", s.reload.message);
    try testing.expectEqualSlices(u64, &.{ 4, 0, 3 }, s.hits);
    try testing.expectEqual(State.Verdict.proxy, s.flows[0].verdict);
    try testing.expectEqualStrings("youtube.com", s.flows[0].host);
}
