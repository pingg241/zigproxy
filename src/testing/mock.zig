//! Small, real servers for tests: an echo server and SOCKS5 / HTTP CONNECT
//! proxies that record what they were asked for. They speak just enough of
//! each protocol to stand in for the real thing on loopback.

const std = @import("std");
const Io = std.Io;
const net = Io.net;

/// Listens on 127.0.0.1 on an ephemeral port and runs `handler` for every
/// connection until `stop` is called.
pub fn Server(comptime Context: type, comptime handler: fn (*Context, Io, net.Stream) void) type {
    return struct {
        const Self = @This();

        io: Io,
        listener: net.Server,
        context: *Context,
        future: Io.Future(Io.Cancelable!void),

        pub fn start(self: *Self, io: Io, context: *Context) !void {
            const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
            self.* = .{ .io = io, .listener = try addr.listen(io, .{}), .context = context, .future = undefined };
            self.future = try io.concurrent(acceptLoop, .{self});
        }

        pub fn address(self: *const Self) net.IpAddress {
            return self.listener.socket.address;
        }

        pub fn stop(self: *Self) void {
            self.future.cancel(self.io) catch {};
            self.listener.deinit(self.io);
        }

        fn acceptLoop(self: *Self) Io.Cancelable!void {
            var group: Io.Group = .init;
            defer group.cancel(self.io);
            while (true) {
                const conn = self.listener.accept(self.io) catch |err| switch (err) {
                    error.Canceled => |e| return e,
                    else => continue,
                };
                group.concurrent(self.io, serveOne, .{ self, conn }) catch conn.close(self.io);
            }
        }

        fn serveOne(self: *Self, conn: net.Stream) void {
            defer conn.close(self.io);
            handler(self.context, self.io, conn);
        }
    };
}

// ---------------------------------------------------------------- silent ---

/// Accepts and reads, but never answers: a proxy that has hung.
pub const Silent = struct {
    pub const Running = Server(Silent, handle);

    pub fn handle(_: *Silent, io: Io, conn: net.Stream) void {
        var buf: [256]u8 = undefined;
        var reader = conn.reader(io, &buf);
        _ = reader.interface.discardRemaining() catch {};
    }
};

// ------------------------------------------------------------------ echo ---

pub const Echo = struct {
    /// Sent as soon as a client connects, before any echoing.
    banner: []const u8 = "",
    /// Answer only once the client has finished sending (seen EOF), with
    /// everything it sent: proves a half-close reached the destination.
    after_eof: bool = false,

    pub fn handle(e: *Echo, io: Io, conn: net.Stream) void {
        var w = conn.writer(io, &.{});
        w.interface.writeAll(e.banner) catch return;
        var buf: [4096]u8 = undefined;
        var len: usize = 0;
        while (len < buf.len) {
            var data: [1][]u8 = .{buf[len..]};
            const n = conn.read(io, &data) catch return;
            if (n == 0) break;
            if (e.after_eof) len += n else w.interface.writeAll(buf[0..n]) catch return;
        }
        w.interface.writeAll(buf[0..len]) catch return;
    }

    pub const Running = Server(Echo, handle);
};

// ---------------------------------------------------------------- proxies ---

pub const Proxy = struct {
    kind: Kind,
    /// Required credentials, if any.
    username: ?[]const u8 = null,
    password: ?[]const u8 = null,
    /// Where every tunnel really goes, whatever was asked for (so tests can
    /// ask for names that do not resolve). Null: connect to what was asked.
    upstream: ?net.IpAddress = null,

    mutex: Io.Mutex = .init,
    /// The last tunnel target as the client wrote it ("host:port").
    last_target: [300]u8 = undefined,
    last_target_len: usize = 0,
    tunnels: std.atomic.Value(u32) = .init(0),

    pub const Kind = enum { socks5, http };

    pub fn lastTarget(p: *Proxy, io: Io, out: []u8) []const u8 {
        p.mutex.lockUncancelable(io);
        defer p.mutex.unlock(io);
        const n = @min(out.len, p.last_target_len);
        @memcpy(out[0..n], p.last_target[0..n]);
        return out[0..n];
    }

    fn record(p: *Proxy, io: Io, comptime fmt: []const u8, args: anytype) void {
        p.mutex.lockUncancelable(io);
        defer p.mutex.unlock(io);
        p.last_target_len = if (std.fmt.bufPrint(&p.last_target, fmt, args)) |m| m.len else |_| 0;
    }

    pub fn handle(p: *Proxy, io: Io, conn: net.Stream) void {
        var rbuf: [1024]u8 = undefined;
        var reader = conn.reader(io, &rbuf);
        var wbuf: [1024]u8 = undefined;
        var writer = conn.writer(io, &wbuf);
        const r = &reader.interface;
        const w = &writer.interface;
        const target = switch (p.kind) {
            .socks5 => p.socks5Handshake(io, r, w),
            .http => p.httpHandshake(io, r, w),
        } catch return;
        const remote = target.connect(io, .{ .mode = .stream }) catch return;
        defer remote.close(io);
        _ = p.tunnels.fetchAdd(1, .monotonic);
        switch (p.kind) {
            .socks5 => w.writeAll(&.{ 5, 0, 0, 1, 127, 0, 0, 1, 0, 0 }) catch return,
            .http => w.writeAll("HTTP/1.1 200 Connection established\r\n\r\n") catch return,
        }
        w.flush() catch return;
        // Whatever the client pipelined after its request is already buffered.
        var rw = remote.writer(io, &.{});
        rw.interface.writeAll(r.buffered()) catch return;
        splice(io, conn, remote);
    }

    const HandshakeError = error{Refused} || Io.Reader.Error || Io.Reader.DelimiterError || Io.Writer.Error;

    /// Strict about turn-taking, like a minimal server that reads one phase
    /// at a time: a client that sends ahead of an answer is dropped.
    fn socks5Handshake(p: *Proxy, io: Io, r: *Io.Reader, w: *Io.Writer) HandshakeError!net.IpAddress {
        const head = try r.takeArray(2);
        if (head[0] != 5) return error.Refused;
        const methods = try r.take(head[1]);
        try expectTurn(r);
        const want: u8 = if (p.username != null) 2 else 0;
        if (std.mem.indexOfScalar(u8, methods, want) == null) {
            try w.writeAll(&.{ 5, 0xff });
            try w.flush();
            return error.Refused;
        }
        try w.writeAll(&.{ 5, want });
        try w.flush();
        if (want == 2) {
            _ = try r.takeByte();
            const user = try r.take(try r.takeByte());
            const user_ok = std.mem.eql(u8, user, p.username.?);
            const pass = try r.take(try r.takeByte());
            const ok = user_ok and std.mem.eql(u8, pass, p.password orelse "");
            try expectTurn(r);
            try w.writeAll(&.{ 1, @intFromBool(!ok) });
            try w.flush();
            if (!ok) return error.Refused;
        }
        const req = try r.takeArray(4);
        if (req[1] != 1) return error.Refused;
        var dest: net.IpAddress = undefined;
        switch (req[3]) {
            1 => {
                const b = (try r.takeArray(4)).*;
                const port = try r.takeInt(u16, .big);
                dest = .{ .ip4 = .{ .bytes = b, .port = port } };
                p.record(io, "{d}.{d}.{d}.{d}:{d}", .{ b[0], b[1], b[2], b[3], port });
            },
            4 => {
                const b = (try r.takeArray(16)).*;
                const port = try r.takeInt(u16, .big);
                dest = .{ .ip6 = .{ .bytes = b, .port = port } };
                p.record(io, "{f}", .{dest});
            },
            3 => {
                const name = try r.take(try r.takeByte());
                const port = try r.takeInt(u16, .big);
                p.record(io, "{s}:{d}", .{ name, port });
                dest = p.upstream orelse return error.Refused;
            },
            else => return error.Refused,
        }
        return p.upstream orelse dest;
    }

    fn expectTurn(r: *Io.Reader) error{Refused}!void {
        if (r.bufferedLen() != 0) return error.Refused;
    }

    fn httpHandshake(p: *Proxy, io: Io, r: *Io.Reader, w: *Io.Writer) HandshakeError!net.IpAddress {
        const line = try r.takeDelimiterInclusive('\n');
        var it = std.mem.tokenizeScalar(u8, std.mem.trimEnd(u8, line, "\r\n"), ' ');
        if (!std.mem.eql(u8, it.next() orelse "", "CONNECT")) return error.Refused;
        p.record(io, "{s}", .{it.next() orelse ""});
        var authorized = p.username == null;
        while (true) {
            const header = std.mem.trimEnd(u8, try r.takeDelimiterInclusive('\n'), "\r\n");
            if (header.len == 0) break;
            const prefix = "Proxy-Authorization: Basic ";
            if (p.username) |u| if (std.ascii.startsWithIgnoreCase(header, prefix)) {
                var plain: [600]u8 = undefined;
                const decoded = plain[0 .. std.base64.standard.Decoder.calcSizeForSlice(header[prefix.len..]) catch 0];
                std.base64.standard.Decoder.decode(decoded, header[prefix.len..]) catch {};
                var expect: [600]u8 = undefined;
                authorized = std.mem.eql(u8, decoded, std.fmt.bufPrint(&expect, "{s}:{s}", .{ u, p.password orelse "" }) catch "");
            };
        }
        if (!authorized) {
            try w.writeAll("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n");
            try w.flush();
            return error.Refused;
        }
        return p.upstream orelse error.Refused;
    }

    pub const Running = Server(Proxy, handle);
};

/// Copies both ways until both directions end.
pub fn splice(io: Io, a: net.Stream, b: net.Stream) void {
    var other = io.concurrent(copy, .{ io, b, a }) catch return;
    copy(io, a, b);
    other.await(io);
}

fn copy(io: Io, from: net.Stream, to: net.Stream) void {
    var buf: [4096]u8 = undefined;
    var w = to.writer(io, &.{});
    while (true) {
        var data: [1][]u8 = .{&buf};
        const n = from.read(io, &data) catch break;
        if (n == 0) break;
        w.interface.writeAll(buf[0..n]) catch break;
    }
    to.shutdown(io, .send) catch {};
}
