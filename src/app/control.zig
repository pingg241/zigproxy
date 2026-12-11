//! The control interface: a small HTTP server on the loopback address that
//! reports what the relay is doing, edits the configuration, and reloads or
//! stops the program. The desktop app drives zigproxy through it, so the app
//! itself needs no privileges. Only this host can reach it, and only with the
//! token: every call carries it in a header, which a web page cannot set for
//! another site. The Host header must name the loopback address, so a
//! hostile name resolving to 127.0.0.1 cannot reach it from a browser either.

const Control = @This();

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const net = Io.net;
const Allocator = std.mem.Allocator;
const core = @import("core");
const engine_mod = @import("engine");
const options = @import("options");

const Config = core.Config;
const Engine = engine_mod.Engine;
const Monitor = engine_mod.Monitor;
const log = std.log.scoped(.control);

pub const Event = enum { stop, reload };

gpa: Allocator,
engine: *Engine,
/// The configuration file, as given on the command line.
config_path: []const u8,
scope: ?[]const u8,
relay_port: u16,
/// The interface's own port, for checking Host headers.
port: u16 = 0,
token: [32]u8,
started_ms: i64,
/// Asks the program to stop or reload, as a signal would.
request: *const fn (Event) void,
/// How the last reload went; guarded by `mutex`.
mutex: Io.Mutex = .init,
reload_failed: bool = false,
reload_message: [256]u8 = undefined,
reload_message_len: usize = 0,

/// Requests larger than this are refused (a configuration is at most 1 MiB).
const max_body = 1 << 20;
const max_head = 16 * 1024;

/// `token` is the one the caller was given, or null for a random one.
pub fn init(gpa: Allocator, io: Io, e: *Engine, config_path: []const u8, scope: ?[]const u8, relay_port: u16, token: ?[32]u8, request: *const fn (Event) void) Control {
    var raw: [16]u8 = undefined;
    io.random(&raw);
    return .{
        .gpa = gpa,
        .engine = e,
        .config_path = config_path,
        .scope = scope,
        .relay_port = relay_port,
        .token = token orelse std.fmt.bytesToHex(raw, .lower),
        .started_ms = wallMs(io),
        .request = request,
    };
}

/// Reads a token from a file: 32 hexadecimal digits, with optional white
/// space around them. The desktop app writes it there, readable only by its user, so it
/// never appears on a command line that other users can list.
pub fn readToken(gpa: Allocator, io: Io, path: []const u8) ![32]u8 {
    const text = try Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(128));
    defer gpa.free(text);
    return parseToken(text) orelse error.InvalidToken;
}

fn parseToken(text: []const u8) ?[32]u8 {
    const t = std.mem.trim(u8, text, " \t\r\n");
    if (t.len != 32) return null;
    var token: [32]u8 = undefined;
    for (t, &token) |ch, *out| out.* = switch (ch) {
        '0'...'9', 'a'...'f' => ch,
        'A'...'F' => ch + ('a' - 'A'),
        else => return null,
    };
    return token;
}

fn wallMs(io: Io) i64 {
    return Io.Clock.real.now(io).toMilliseconds();
}

pub fn listen(c: *Control, io: Io, port: u16) net.IpAddress.ListenError!net.Server {
    const addr: net.IpAddress = .{ .ip4 = .loopback(port) };
    const server = try addr.listen(io, .{ .reuse_address = true });
    c.port = server.socket.address.getPort();
    return server;
}

/// Records how a reload went, for the app to show.
pub fn noteReload(c: *Control, io: Io, failure: ?[]const u8) void {
    c.mutex.lockUncancelable(io);
    defer c.mutex.unlock(io);
    c.reload_failed = failure != null;
    const m = failure orelse "";
    c.reload_message_len = @min(m.len, c.reload_message.len);
    @memcpy(c.reload_message[0..c.reload_message_len], m[0..c.reload_message_len]);
}

/// Serves until canceled.
pub fn run(c: *Control, io: Io, server: *net.Server) Io.Cancelable!void {
    var connections: Io.Group = .init;
    defer connections.cancel(io);
    while (true) {
        const conn = server.accept(io) catch |err| switch (err) {
            error.Canceled => |e| return e,
            else => {
                log.warn("accept: {t}", .{err});
                continue;
            },
        };
        connections.concurrent(io, serve, .{ c, io, conn }) catch conn.close(io);
    }
}

fn serve(c: *Control, io: Io, conn: net.Stream) void {
    defer conn.close(io);
    var in_buf: [max_head]u8 = undefined;
    var reader = conn.reader(io, &in_buf);
    var out_buf: [8 * 1024]u8 = undefined;
    var writer = conn.writer(io, &out_buf);
    const w = &writer.interface;

    var req: Request = .{};
    req.readHead(&reader.interface) catch |err| {
        if (err == error.BadRequest) respond(w, .bad_request, "text/plain", "bad request") catch {};
        return;
    };
    var body: []u8 = &.{};
    defer c.gpa.free(body);
    if (req.content_length > 0) {
        if (req.content_length > max_body) return respond(w, .payload_too_large, "text/plain", "too large") catch {};
        body = c.gpa.alloc(u8, req.content_length) catch return;
        reader.interface.readSliceAll(body) catch return;
    }
    c.handle(io, &req, body, w) catch {};
}

// ---------------------------------------------------------------- routing ---

const Status = enum(u16) {
    ok = 200,
    accepted = 202,
    bad_request = 400,
    unauthorized = 401,
    forbidden = 403,
    not_found = 404,
    method_not_allowed = 405,
    payload_too_large = 413,
    misdirected = 421,
    unprocessable = 422,
    internal = 500,

    fn phrase(s: Status) []const u8 {
        return switch (s) {
            .ok => "OK",
            .accepted => "Accepted",
            .bad_request => "Bad Request",
            .unauthorized => "Unauthorized",
            .forbidden => "Forbidden",
            .not_found => "Not Found",
            .method_not_allowed => "Method Not Allowed",
            .payload_too_large => "Payload Too Large",
            .misdirected => "Misdirected Request",
            .unprocessable => "Unprocessable Content",
            .internal => "Internal Server Error",
        };
    }
};

fn respond(w: *Io.Writer, status: Status, content_type: []const u8, body: []const u8) Io.Writer.Error!void {
    try w.print("HTTP/1.1 {d} {s}\r\nContent-Type: {s}\r\nContent-Length: {d}\r\n", .{ @backingInt(status), status.phrase(), content_type, body.len });
    try w.writeAll("Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n");
    try w.writeAll(body);
    try w.flush();
}

const json_type = "application/json; charset=utf-8";

fn handle(c: *Control, io: Io, req: *const Request, body: []const u8, w: *Io.Writer) !void {
    if (!c.hostAllowed(req.host())) return respond(w, .misdirected, "text/plain", "unknown host");
    const path = req.path();
    if (!std.mem.startsWith(u8, path, "/api/")) return respond(w, .not_found, json_type, "{\"ok\":false,\"error\":\"not found\"}");
    if (!c.authorized(req)) return respond(w, .unauthorized, json_type, "{\"ok\":false,\"error\":\"unauthorized\"}");
    // A web page cannot add the token, but refuse one outright.
    if (req.origin()) |o| if (!c.originAllowed(o)) return respond(w, .forbidden, json_type, "{\"ok\":false,\"error\":\"cross-origin request\"}");

    var out: Io.Writer.Allocating = .init(c.gpa);
    defer out.deinit();
    const j = &out.writer;
    const api = path["/api/".len..];
    const status: Status = if (std.mem.eql(u8, api, "state") and req.method == .GET) blk: {
        try c.writeState(io, j);
        break :blk .ok;
    } else if (std.mem.eql(u8, api, "config") and req.method == .GET) blk: {
        const snap = c.engine.acquire();
        defer c.engine.release(snap);
        try j.print("{{\"generation\":{d},\"path\":", .{snap.generation});
        try writeString(j, c.config_path);
        try j.writeAll(",\"source\":");
        try writeString(j, snap.config.source);
        try j.writeAll("}");
        break :blk .ok;
    } else if (std.mem.eql(u8, api, "timing") and req.method == .GET) blk: {
        try engine_mod.timing.writeJson(j);
        break :blk .ok;
    } else if (std.mem.eql(u8, api, "timing/reset") and req.method == .POST) blk: {
        engine_mod.timing.reset();
        try j.writeAll("{\"ok\":true}");
        break :blk .ok;
    } else if (std.mem.eql(u8, api, "check") and req.method == .POST) blk: {
        try check(c.gpa, body, j);
        break :blk .ok;
    } else if (std.mem.eql(u8, api, "config") and req.method == .PUT) blk: {
        break :blk try c.save(io, body, j);
    } else if (std.mem.eql(u8, api, "reload") and req.method == .POST) blk: {
        c.request(.reload);
        try j.writeAll("{\"ok\":true}");
        break :blk .accepted;
    } else if (std.mem.eql(u8, api, "stop") and req.method == .POST) blk: {
        log.info("stop requested through the control interface", .{});
        c.request(.stop);
        try j.writeAll("{\"ok\":true}");
        break :blk .accepted;
    } else return respond(w, .not_found, json_type, "{\"ok\":false,\"error\":\"not found\"}");
    return respond(w, status, json_type, out.written());
}

fn hostAllowed(c: *const Control, host: []const u8) bool {
    var buf: [32]u8 = undefined;
    for ([_][]const u8{ "127.0.0.1", "localhost" }) |name| {
        const want = std.fmt.bufPrint(&buf, "{s}:{d}", .{ name, c.port }) catch continue;
        if (std.ascii.eqlIgnoreCase(host, want)) return true;
    }
    return false;
}

fn originAllowed(c: *const Control, origin: []const u8) bool {
    const prefix = "http://";
    return std.mem.startsWith(u8, origin, prefix) and c.hostAllowed(origin[prefix.len..]);
}

fn authorized(c: *const Control, req: *const Request) bool {
    const prefix = "Bearer ";
    const auth = req.authorization();
    if (auth.len != prefix.len + c.token.len or !std.mem.startsWith(u8, auth, prefix)) return false;
    // Compare in constant time, so timing reveals nothing of the token.
    var diff: u8 = 0;
    for (auth[prefix.len..], c.token) |a, b| diff |= a ^ b;
    return diff == 0;
}

// ------------------------------------------------------------------- api ---

/// Validates a configuration without applying it.
fn check(gpa: Allocator, text: []const u8, j: *Io.Writer) !void {
    var diag: Config.Diagnostic = .{};
    var config = Config.parse(gpa, text, &diag) catch |err| {
        try j.writeAll("{\"ok\":false,\"error\":");
        try writeString(j, if (err == error.InvalidConfig) diag.message() else @errorName(err));
        return j.writeAll("}");
    };
    defer config.deinit();
    try j.print("{{\"ok\":true,\"summary\":\"{d} proxies, {d} rules\",\"warnings\":[", .{ config.proxies.len, config.rules.len });
    var first = true;
    for (0..config.rules.len) |i| if (config.fallsBackForUdp(i)) {
        if (!first) try j.writeAll(",");
        first = false;
        var buf: [160]u8 = undefined;
        try writeString(j, std.fmt.bufPrint(&buf, "rule {d} sends UDP to a proxy that cannot carry it; that UDP is {s}.", .{
            i + 1, if (config.udp_fallback == .block) "blocked" else "sent direct",
        }) catch "");
    };
    try j.writeAll("]}");
}

/// Validates, writes the file, and asks for a reload.
fn save(c: *Control, io: Io, text: []const u8, j: *Io.Writer) !Status {
    var diag: Config.Diagnostic = .{};
    var config = Config.parse(c.gpa, text, &diag) catch |err| {
        try j.writeAll("{\"ok\":false,\"error\":");
        try writeString(j, if (err == error.InvalidConfig) diag.message() else @errorName(err));
        try j.writeAll("}");
        return .unprocessable;
    };
    config.deinit();
    Io.Dir.cwd().writeFile(io, .{ .sub_path = c.config_path, .data = text }) catch |err| {
        log.warn("{s}: {t}", .{ c.config_path, err });
        try j.writeAll("{\"ok\":false,\"error\":");
        var buf: [96]u8 = undefined;
        try writeString(j, std.fmt.bufPrint(&buf, "could not write the file: {t}", .{err}) catch "could not write the file");
        try j.writeAll("}");
        return .internal;
    };
    log.info("{s} saved through the control interface", .{c.config_path});
    c.request(.reload);
    try j.writeAll("{\"ok\":true}");
    return .ok;
}

fn writeState(c: *Control, io: Io, j: *Io.Writer) !void {
    const entries = try c.gpa.alloc(Monitor.Entry, Monitor.capacity);
    defer c.gpa.free(entries);
    var totals: Monitor.Totals = undefined;
    const n = c.engine.monitor.read(io, entries, &totals);

    const snap = c.engine.acquire();
    defer c.engine.release(snap);

    try j.print("{{\"version\":\"{s}\",\"platform\":\"{t}\",\"redirect\":", .{ options.version, builtin.os.tag });
    try writeString(j, switch (builtin.os.tag) {
        .linux => "cgroup v2 eBPF",
        .windows => "WinDivert",
        .macos => "pf",
        else => "",
    });
    try j.writeAll(",\"scope\":");
    if (c.scope) |s| try writeString(j, s) else try j.writeAll("null");
    try j.print(",\"relay_port\":{d},\"config_path\":", .{c.relay_port});
    try writeString(j, c.config_path);
    try j.print(",\"started_ms\":{d},\"now_ms\":{d},\"generation\":{d},\"enabled\":{},", .{ c.started_ms, wallMs(io), snap.generation, snap.config.enabled });
    {
        c.mutex.lockUncancelable(io);
        defer c.mutex.unlock(io);
        try j.print("\"reload\":{{\"ok\":{},\"message\":", .{!c.reload_failed});
        try writeString(j, c.reload_message[0..c.reload_message_len]);
        try j.writeAll("},");
    }
    try j.print("\"totals\":{{\"proxy\":{d},\"direct\":{d},\"block\":{d},\"sent\":{d},\"received\":{d}}},\"hits\":[", .{
        totals.proxy, totals.direct, totals.block, totals.sent, totals.received,
    });
    for (snap.hits, 0..) |*h, i| {
        if (i > 0) try j.writeAll(",");
        try j.print("{d}", .{h.load(.monotonic)});
    }
    try j.writeAll("],\"flows\":[");
    for (entries[0..n], 0..) |*e, i| {
        if (i > 0) try j.writeAll(",");
        try writeEntry(j, e);
    }
    try j.writeAll("]}");
}

fn writeEntry(j: *Io.Writer, e: *const Monitor.Entry) !void {
    try j.print("{{\"id\":{d},\"start_ms\":{d},\"end_ms\":{d},\"udp\":{},\"pid\":{d},\"exe\":", .{ e.id, e.start_ms, e.end_ms, e.udp, e.pid });
    try writeString(j, e.exe.slice());
    try j.print(",\"dst\":\"{f}\",\"port\":{d},\"host\":", .{ core.pattern.fmtIp(e.dst), e.port });
    try writeString(j, e.host.slice());
    try j.print(",\"rule\":{d},\"verdict\":\"{t}\",\"via\":", .{ e.rule, e.verdict });
    try writeString(j, e.via.slice());
    try j.print(",\"fallback\":{},\"failed\":{},\"sent\":{d},\"received\":{d}}}", .{ e.fallback, e.failed, e.sent, e.received });
}

/// A JSON string. Bytes that are not valid UTF-8 become U+FFFD, so the
/// document stays valid whatever a process or host name holds.
pub fn writeString(w: *Io.Writer, s: []const u8) Io.Writer.Error!void {
    try w.writeByte('"');
    var i: usize = 0;
    while (i < s.len) {
        const b = s[i];
        const len = std.unicode.utf8ByteSequenceLength(b) catch 0;
        if (len > 1) {
            if (i + len <= s.len and std.unicode.utf8ValidateSlice(s[i..][0..len])) {
                try w.writeAll(s[i..][0..len]);
                i += len;
            } else {
                try w.writeAll("\u{fffd}");
                i += 1;
            }
            continue;
        }
        switch (b) {
            '"' => try w.writeAll("\\\""),
            '\\' => try w.writeAll("\\\\"),
            '\n' => try w.writeAll("\\n"),
            '\r' => try w.writeAll("\\r"),
            '\t' => try w.writeAll("\\t"),
            0...8, 11, 12, 14...0x1f, 0x7f => try w.print("\\u{x:0>4}", .{b}),
            0x80...0xff => try w.writeAll("\u{fffd}"),
            else => try w.writeByte(b),
        }
        i += 1;
    }
    try w.writeByte('"');
}

// --------------------------------------------------------------- requests ---

/// The parts of a request head the interface looks at. Values are copied
/// out of the reader's buffer, which later reads reuse.
pub const Request = struct {
    method: Method = .GET,
    target_buf: [512]u8 = undefined,
    target_len: usize = 0,
    host_buf: [256]u8 = undefined,
    host_len: usize = 0,
    auth_buf: [128]u8 = undefined,
    auth_len: usize = 0,
    origin_buf: [256]u8 = undefined,
    origin_len: ?usize = null,
    content_length: usize = 0,

    pub const Method = enum { GET, HEAD, POST, PUT, DELETE, OPTIONS };

    pub fn path(r: *const Request) []const u8 {
        const t = r.target_buf[0..r.target_len];
        const end = std.mem.indexOfAny(u8, t, "?#") orelse t.len;
        return t[0..end];
    }
    pub fn host(r: *const Request) []const u8 {
        return r.host_buf[0..r.host_len];
    }
    pub fn authorization(r: *const Request) []const u8 {
        return r.auth_buf[0..r.auth_len];
    }
    pub fn origin(r: *const Request) ?[]const u8 {
        return if (r.origin_len) |n| r.origin_buf[0..n] else null;
    }

    pub const Error = error{ BadRequest, EndOfStream, ReadFailed };

    pub fn readHead(r: *Request, in: *Io.Reader) Error!void {
        const first = try line(in);
        var it = std.mem.splitScalar(u8, first, ' ');
        r.method = std.meta.stringToEnum(Method, it.next() orelse "") orelse return error.BadRequest;
        const target = it.next() orelse return error.BadRequest;
        const version = it.next() orelse return error.BadRequest;
        if (it.next() != null or !std.mem.startsWith(u8, version, "HTTP/1.")) return error.BadRequest;
        r.target_len = try copy(&r.target_buf, target);
        var lines: usize = 0;
        while (true) : (lines += 1) {
            if (lines > 100) return error.BadRequest;
            const l = try line(in);
            if (l.len == 0) return;
            const colon = std.mem.indexOfScalar(u8, l, ':') orelse return error.BadRequest;
            const name = l[0..colon];
            const value = std.mem.trim(u8, l[colon + 1 ..], " \t");
            if (std.ascii.eqlIgnoreCase(name, "host")) {
                r.host_len = try copy(&r.host_buf, value);
            } else if (std.ascii.eqlIgnoreCase(name, "authorization")) {
                r.auth_len = copy(&r.auth_buf, value) catch 0;
            } else if (std.ascii.eqlIgnoreCase(name, "origin")) {
                r.origin_len = try copy(&r.origin_buf, value);
            } else if (std.ascii.eqlIgnoreCase(name, "content-length")) {
                r.content_length = std.fmt.parseInt(usize, value, 10) catch return error.BadRequest;
            } else if (std.ascii.eqlIgnoreCase(name, "transfer-encoding")) {
                return error.BadRequest; // bodies come with a length
            }
        }
    }

    fn copy(buf: []u8, value: []const u8) error{BadRequest}!usize {
        if (value.len > buf.len) return error.BadRequest;
        @memcpy(buf[0..value.len], value);
        return value.len;
    }

    fn line(in: *Io.Reader) Error![]const u8 {
        const l = in.takeDelimiterInclusive('\n') catch |err| return switch (err) {
            error.StreamTooLong => error.BadRequest,
            else => |e| e,
        };
        return std.mem.trimEnd(u8, l, "\r\n");
    }
};

// ------------------------------------------------------------------ tests ---

const testing = std.testing;

test "request heads are parsed and limited" {
    var r: Io.Reader = .fixed("PUT /api/config?x=1 HTTP/1.1\r\nHost: 127.0.0.1:7080\r\nAuthorization: Bearer abc\r\n" ++
        "Origin: http://127.0.0.1:7080\r\nContent-Length: 12\r\n\r\n{\"rules\":[]}");
    var req: Request = .{};
    try req.readHead(&r);
    try testing.expectEqual(Request.Method.PUT, req.method);
    try testing.expectEqualStrings("/api/config", req.path());
    try testing.expectEqualStrings("127.0.0.1:7080", req.host());
    try testing.expectEqualStrings("Bearer abc", req.authorization());
    try testing.expectEqualStrings("http://127.0.0.1:7080", req.origin().?);
    try testing.expectEqual(12, req.content_length);
    try testing.expectEqualStrings("{\"rules\":[]}", r.buffered());

    const bad = [_][]const u8{
        "FROB / HTTP/1.1\r\n\r\n",
        "GET /\r\n\r\n",
        "GET / HTTP/1.1\r\nno colon\r\n\r\n",
        "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
        "POST / HTTP/1.1\r\nContent-Length: -1\r\n\r\n",
    };
    for (bad) |text| {
        var b: Io.Reader = .fixed(text);
        var q: Request = .{};
        try testing.expectError(error.BadRequest, q.readHead(&b));
    }
}

test "JSON strings are escaped and stay valid UTF-8" {
    var buf: [128]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    try writeString(&w, "a\"b\\c\n\x01\u{4e2d}\xff");
    try testing.expectEqualStrings("\"a\\\"b\\\\c\\n\\u0001\u{4e2d}\u{fffd}\"", w.buffered());
}

fn ignore(_: Event) void {}

var requested: ?Event = null;
fn remember(e: Event) void {
    requested = e;
}

fn testControl(e: *Engine, path: []const u8) Control {
    var c = init(testing.allocator, testing.io, e, path, null, 24010, "0123456789abcdef0123456789abcdef".*, remember);
    c.port = 7080;
    return c;
}

fn call(c: *Control, text: []const u8) ![]u8 {
    var r: Io.Reader = .fixed(text);
    var req: Request = .{};
    try req.readHead(&r);
    var out: Io.Writer.Allocating = .init(testing.allocator);
    errdefer out.deinit();
    try c.handle(testing.io, &req, r.buffered(), &out.writer);
    return out.toOwnedSlice();
}

const auth_headers = "Host: 127.0.0.1:7080\r\nAuthorization: Bearer 0123456789abcdef0123456789abcdef\r\n";

test "the API needs the token and a loopback Host" {
    var diag: Config.Diagnostic = .{};
    const e = try Engine.create(testing.allocator, testing.io, try .parse(testing.allocator, "{}", &diag));
    defer e.destroy();
    var c = testControl(e, "unused.json");

    const cases = [_]struct { []const u8, []const u8 }{
        .{ "GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:7080\r\n\r\n", "HTTP/1.1 401 " },
        .{ "GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:7080\r\nAuthorization: Bearer 0123456789abcdef0123456789abcdeX\r\n\r\n", "HTTP/1.1 401 " },
        .{ "GET /api/state HTTP/1.1\r\nHost: evil.example:7080\r\nAuthorization: Bearer 0123456789abcdef0123456789abcdef\r\n\r\n", "HTTP/1.1 421 " },
        .{ "GET / HTTP/1.1\r\nHost: evil.example:7080\r\n\r\n", "HTTP/1.1 421 " },
        .{ "POST /api/stop HTTP/1.1\r\n" ++ auth_headers ++ "Origin: http://evil.example\r\n\r\n", "HTTP/1.1 403 " },
        .{ "GET /api/nope HTTP/1.1\r\n" ++ auth_headers ++ "\r\n", "HTTP/1.1 404 " },
        .{ "GET / HTTP/1.1\r\nHost: 127.0.0.1:7080\r\n\r\n", "HTTP/1.1 404 " },
        .{ "GET /api/state HTTP/1.1\r\nHost: localhost:7080\r\nAuthorization: Bearer 0123456789abcdef0123456789abcdef\r\n\r\n", "HTTP/1.1 200 " },
    };
    for (cases) |case| {
        const got = try call(&c, case[0]);
        defer testing.allocator.free(got);
        try testing.expectStringStartsWith(got, case[1]);
    }
    try testing.expectEqual(null, requested);

    const stop = try call(&c, "POST /api/stop HTTP/1.1\r\n" ++ auth_headers ++ "Origin: http://127.0.0.1:7080\r\n\r\n");
    defer testing.allocator.free(stop);
    try testing.expectStringStartsWith(stop, "HTTP/1.1 202 ");
    try testing.expectEqual(Event.stop, requested.?);
    requested = null;
}

fn bodyOf(response: []const u8) []const u8 {
    const at = std.mem.indexOf(u8, response, "\r\n\r\n").?;
    return response[at + 4 ..];
}

test "state reports flows, totals and rule hits as JSON" {
    var diag: Config.Diagnostic = .{};
    const e = try Engine.create(testing.allocator, testing.io, try .parse(testing.allocator,
        \\{"proxies":[{"id":1,"name":"socks","type":"socks5","host":"127.0.0.1","port":1080}],
        \\ "rules":[{"processes":["curl"],"action":"proxy"}]}
    , &diag));
    defer e.destroy();
    var c = testControl(e, "unused.json");

    const snap = e.acquire();
    const decision = snap.config.decide(.{ .transport = .tcp, .dst = core.pattern.ipFromV4(.{ 192, 0, 2, 7 }), .port = 443, .exe = "/usr/bin/curl" });
    snap.count(decision.rule);
    var counters: engine_mod.stream.Counters = .{};
    const h = e.monitor.open(testing.io, .{ .udp = false, .pid = 42, .dst = core.pattern.ipFromV4(.{ 192, 0, 2, 7 }), .port = 443, .exe = "curl", .host = "example.com", .decision = decision }, &counters);
    e.release(snap);
    _ = counters.received.fetchAdd(1234, .monotonic);

    const got = try call(&c, "GET /api/state HTTP/1.1\r\n" ++ auth_headers ++ "\r\n");
    defer testing.allocator.free(got);
    e.monitor.close(testing.io, h, false);

    const State = struct {
        generation: u64,
        hits: []const u64,
        totals: struct { proxy: u64, received: u64 },
        flows: []const struct { exe: []const u8, host: []const u8, dst: []const u8, port: u16, rule: i32, verdict: []const u8, via: []const u8, received: u64, end_ms: i64 },
    };
    const parsed = try std.json.parseFromSlice(State, testing.allocator, bodyOf(got), .{ .ignore_unknown_fields = true });
    defer parsed.deinit();
    const s = parsed.value;
    try testing.expectEqual(1, s.generation);
    try testing.expectEqualSlices(u64, &.{ 1, 0 }, s.hits);
    try testing.expectEqual(1, s.totals.proxy);
    try testing.expectEqual(1234, s.totals.received);
    try testing.expectEqual(1, s.flows.len);
    const f = s.flows[0];
    try testing.expectEqualStrings("curl", f.exe);
    try testing.expectEqualStrings("example.com", f.host);
    try testing.expectEqualStrings("192.0.2.7", f.dst);
    try testing.expectEqualStrings("proxy", f.verdict);
    try testing.expectEqualStrings("socks", f.via);
    try testing.expectEqual(0, f.rule);
    try testing.expectEqual(0, f.end_ms);
}

test "saving validates, writes the file and asks for a reload" {
    var diag: Config.Diagnostic = .{};
    const e = try Engine.create(testing.allocator, testing.io, try .parse(testing.allocator, "{}", &diag));
    defer e.destroy();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const dir = dir_buf[0..try tmp.dir.realPath(testing.io, &dir_buf)];
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const path = try std.fmt.bufPrint(&path_buf, "{s}/config.json", .{dir});
    var c = testControl(e, path);

    const invalid = try call(&c, "PUT /api/config HTTP/1.1\r\n" ++ auth_headers ++ "\r\n{\"default_proxy\":9}");
    defer testing.allocator.free(invalid);
    try testing.expectStringStartsWith(invalid, "HTTP/1.1 422 ");
    try testing.expect(std.mem.indexOf(u8, invalid, "default_proxy 9 does not exist") != null);
    try testing.expectEqual(null, requested);

    const text = "{\"rules\":[{\"action\":\"block\"}]}";
    const saved = try call(&c, "PUT /api/config HTTP/1.1\r\n" ++ auth_headers ++ "\r\n" ++ text);
    defer testing.allocator.free(saved);
    try testing.expectStringStartsWith(saved, "HTTP/1.1 200 ");
    try testing.expectEqual(Event.reload, requested.?);
    requested = null;
    const written = try Io.Dir.cwd().readFileAlloc(testing.io, path, testing.allocator, .limited(1024));
    defer testing.allocator.free(written);
    try testing.expectEqualStrings(text, written);

    const checked = try call(&c, "POST /api/check HTTP/1.1\r\n" ++ auth_headers ++ "\r\n" ++
        "{\"proxies\":[{\"id\":1,\"type\":\"http\",\"host\":\"h\",\"port\":1}],\"rules\":[{\"action\":\"proxy\"}]}");
    defer testing.allocator.free(checked);
    try testing.expect(std.mem.indexOf(u8, checked, "\"ok\":true,\"summary\":\"1 proxies, 1 rules\"") != null);
    try testing.expect(std.mem.indexOf(u8, checked, "rule 1 sends UDP") != null);
}

test "tokens read from a file are 32 hexadecimal digits" {
    try testing.expectEqualStrings("0123456789abcdef0123456789abcdef", &parseToken("0123456789ABCDEF0123456789abcdef\r\n").?);
    try testing.expectEqual(null, parseToken("0123456789abcdef"));
    try testing.expectEqual(null, parseToken("0123456789abcdef0123456789abcdeg"));
    try testing.expectEqual(null, parseToken("0123456789abcdef 0123456789abcdef"));
}

test "the control interface serves over a real socket" {
    var diag: Config.Diagnostic = .{};
    const e = try Engine.create(testing.allocator, testing.io, try .parse(testing.allocator, "{}", &diag));
    defer e.destroy();
    const io = testing.io;
    var c = init(testing.allocator, io, e, "unused.json", null, 24010, null, ignore);
    var server = try c.listen(io, 0);
    defer server.deinit(io);
    var task = try io.concurrent(run, .{ &c, io, &server });
    defer task.cancel(io) catch {};

    const addr: net.IpAddress = .{ .ip4 = .loopback(c.port) };
    const conn = try addr.connect(io, .{ .mode = .stream });
    defer conn.close(io);
    var head_buf: [64]u8 = undefined;
    const head = try std.fmt.bufPrint(&head_buf, "GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:{d}\r\n\r\n", .{c.port});
    var w = conn.writer(io, &.{});
    try w.interface.writeAll(head);
    var buf: [4096]u8 = undefined;
    var r = conn.reader(io, &buf);
    const status = try r.interface.takeDelimiterInclusive('\n');
    try testing.expectEqualStrings("HTTP/1.1 401 Unauthorized\r\n", status);
}
