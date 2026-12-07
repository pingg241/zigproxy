//! HTTP CONNECT client (RFC 9110 §9.3.6), with Basic proxy authentication.

const std = @import("std");
const Io = std.Io;
const core = @import("core");
const tunnel = @import("tunnel.zig");

const Target = tunnel.Target;
const Error = tunnel.Error;
const Auth = core.Config.Endpoint.Auth;

/// Response heads longer than this are treated as a protocol violation.
pub const max_head_line = 8 * 1024;

pub fn connect(r: *Io.Reader, w: *Io.Writer, target: Target, auth: ?Auth) Error!void {
    try w.print("CONNECT {f} HTTP/1.1\r\nHost: {f}\r\n", .{ target, target });
    if (auth) |a| {
        try w.writeAll("Proxy-Authorization: Basic ");
        try base64Credentials(w, a);
        try w.writeAll("\r\n");
    }
    try w.writeAll("\r\n");
    try w.flush();

    const status = try statusCode(try readLine(r));
    // The rest of the head; a 2xx answer to CONNECT has no body.
    while ((try readLine(r)).len > 0) {}
    return switch (status) {
        200...299 => {},
        407 => error.AuthRejected,
        403 => error.NotAllowed,
        502, 504 => error.TargetUnreachable,
        else => error.ProxyFailure,
    };
}

/// Writes base64("user:password").
fn base64Credentials(w: *Io.Writer, a: Auth) Io.Writer.Error!void {
    var plain: [2 * 256 + 1]u8 = undefined;
    const text = std.fmt.bufPrint(&plain, "{s}:{s}", .{ a.username, a.password }) catch
        return error.WriteFailed; // credentials over 511 bytes
    try std.base64.standard.Encoder.encodeWriter(w, text);
}

/// One header line without its line ending.
fn readLine(r: *Io.Reader) Error![]const u8 {
    const line = r.takeDelimiterInclusive('\n') catch |err| return switch (err) {
        error.StreamTooLong => error.ProtocolViolation,
        else => |e| e,
    };
    return std.mem.trimEnd(u8, line, "\r\n");
}

/// "HTTP/1.1 200 Connection established" -> 200
fn statusCode(line: []const u8) Error!u16 {
    var it = std.mem.tokenizeScalar(u8, line, ' ');
    const proto = it.next() orelse return error.ProtocolViolation;
    if (!std.mem.startsWith(u8, proto, "HTTP/1.")) return error.ProtocolViolation;
    const code = it.next() orelse return error.ProtocolViolation;
    if (code.len != 3) return error.ProtocolViolation;
    return std.fmt.parseInt(u16, code, 10) catch error.ProtocolViolation;
}

// ------------------------------------------------------------------ tests ---

const testing = std.testing;

test "CONNECT with Basic credentials" {
    var r: Io.Reader = .fixed("HTTP/1.0 200 OK\r\nVia: test\r\n\r\ntunnel bytes");
    var out: [256]u8 = undefined;
    var w: Io.Writer = .fixed(&out);
    try connect(&r, &w, .{ .name = .{ .host = "example.com", .port = 443 } }, .{ .username = "Aladdin", .password = "open sesame" });
    try testing.expectEqualStrings(
        "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n" ++
            "Proxy-Authorization: Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==\r\n\r\n",
        w.buffered(),
    );
    try testing.expectEqualStrings("tunnel bytes", r.buffered());
}

test "status codes map to errors" {
    const target: Target = .{ .name = .{ .host = "x", .port = 1 } };
    const cases = [_]struct { []const u8, anyerror }{
        .{ "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\n\r\n", error.AuthRejected },
        .{ "HTTP/1.1 403 Forbidden\n\n", error.NotAllowed },
        .{ "HTTP/1.1 502 Bad Gateway\r\n\r\n", error.TargetUnreachable },
        .{ "HTTP/1.1 500 Oops\r\n\r\n", error.ProxyFailure },
        .{ "SSH-2.0-OpenSSH\r\n\r\n", error.ProtocolViolation },
        .{ "HTTP/1.1 2000 OK\r\n\r\n", error.ProtocolViolation },
        .{ "HTTP/1.1 200 OK\r\n", error.EndOfStream },
    };
    for (cases) |c| {
        var r: Io.Reader = .fixed(c[0]);
        var out: [64]u8 = undefined;
        var w: Io.Writer = .fixed(&out);
        try testing.expectError(c[1], connect(&r, &w, target, null));
    }
}
