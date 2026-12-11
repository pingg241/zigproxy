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

/// Answers every datagram, to whoever sent it, with `banner` and the datagram.
pub const UdpEcho = struct {
    banner: []const u8 = "",
    /// How many datagrams arrived.
    received: std.atomic.Value(u32) = .init(0),
    /// Answer from another address, as a stranger would.
    stranger: std.atomic.Value(bool) = .init(false),

    pub const Running = struct {
        io: Io,
        socket: net.Socket,
        other: net.Socket,
        future: Io.Future(Io.Cancelable!void),

        pub fn start(r: *Running, io: Io, e: *UdpEcho) !void {
            const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
            const socket = try addr.bind(io, .{ .mode = .dgram });
            errdefer socket.close(io);
            r.* = .{ .io = io, .socket = socket, .other = try addr.bind(io, .{ .mode = .dgram }), .future = undefined };
            errdefer r.other.close(io);
            r.future = try io.concurrent(loop, .{ r, e });
        }

        pub fn address(r: *const Running) net.IpAddress {
            return r.socket.address;
        }

        pub fn stop(r: *Running) void {
            r.future.cancel(r.io) catch {};
            r.socket.close(r.io);
            r.other.close(r.io);
        }

        fn loop(r: *Running, e: *UdpEcho) Io.Cancelable!void {
            var in: [2048]u8 = undefined;
            var out: [4096]u8 = undefined;
            while (true) {
                const msg = r.socket.receive(r.io, &in) catch |err| switch (err) {
                    error.Canceled => |c| return c,
                    else => continue,
                };
                _ = e.received.fetchAdd(1, .monotonic);
                @memcpy(out[0..e.banner.len], e.banner);
                @memcpy(out[e.banner.len..][0..msg.data.len], msg.data);
                const from = if (e.stranger.load(.monotonic)) r.other else r.socket;
                from.send(r.io, &msg.from, out[0 .. e.banner.len + msg.data.len]) catch {};
            }
        }
    };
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
    /// Ends each UDP association after relaying this many replies, as a
    /// proxy may; null keeps it until the client closes the control
    /// connection.
    association_replies: ?u32 = null,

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
            .socks5 => switch (p.socks5Handshake(io, r, w) catch return) {
                .connect => |a| a,
                .associate => return p.associate(io, r, w),
            },
            .http => p.httpHandshake(io, r, w) catch return,
        };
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
    const Request = union(enum) { connect: net.IpAddress, associate };

    fn socks5Handshake(p: *Proxy, io: Io, r: *Io.Reader, w: *Io.Writer) HandshakeError!Request {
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
        if (req[1] == 3) {
            _ = try r.take(if (req[3] == 4) 18 else 6); // the client's own address: unused
            try expectTurn(r);
            return .associate;
        }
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
        return .{ .connect = p.upstream orelse dest };
    }

    /// A UDP association on loopback, open until the client closes the
    /// control connection. Datagrams go where their header says (or to
    /// `upstream`), and replies come back with their sender in the header.
    fn associate(p: *Proxy, io: Io, r: *Io.Reader, w: *Io.Writer) void {
        const any: net.IpAddress = .{ .ip4 = .loopback(0) };
        const socket = any.bind(io, .{ .mode = .dgram }) catch return;
        defer socket.close(io);
        const port = socket.address.getPort();
        w.writeAll(&.{ 5, 0, 0, 1, 127, 0, 0, 1, @intCast(port >> 8), @truncate(port) }) catch return;
        w.flush() catch return;
        _ = p.tunnels.fetchAdd(1, .monotonic);
        if (p.association_replies) |n| return relayDatagrams(p, io, socket, n) catch {};
        var relay = io.concurrent(relayDatagrams, .{ p, io, socket, null }) catch return;
        defer relay.cancel(io) catch {};
        _ = r.discardRemaining() catch {};
    }

    fn relayDatagrams(p: *Proxy, io: Io, socket: net.Socket, replies: ?u32) Io.Cancelable!void {
        var left = replies;
        var client: ?net.IpAddress = null;
        // With `upstream` set, answers are passed off as the target's.
        var asked: net.IpAddress = undefined;
        var in: [2048]u8 = undefined;
        var out: [2048 + 22]u8 = undefined;
        while (true) {
            const msg = socket.receive(io, &in) catch |err| switch (err) {
                error.Canceled => |c| return c,
                else => continue,
            };
            if (client == null) client = msg.from;
            if (msg.from.eql(&client.?)) {
                const d = msg.data;
                if (d.len < 10 or d[2] != 0) continue;
                const target: net.IpAddress = switch (d[3]) {
                    1 => .{ .ip4 = .{ .bytes = d[4..8].*, .port = std.mem.readInt(u16, d[8..10], .big) } },
                    4 => if (d.len < 22) continue else .{ .ip6 = .{ .bytes = d[4..20].*, .port = std.mem.readInt(u16, d[20..22], .big) } },
                    else => continue,
                };
                p.record(io, "{f}", .{target});
                asked = target;
                const payload = d[if (d[3] == 1) 10 else 22..];
                socket.send(io, &(p.upstream orelse target), payload) catch {};
            } else {
                const from = (if (p.upstream == null) msg.from else asked).ip4; // tests use IPv4 only
                const port = from.port;
                out[0..10].* = .{ 0, 0, 0, 1, from.bytes[0], from.bytes[1], from.bytes[2], from.bytes[3], @intCast(port >> 8), @truncate(port) };
                @memcpy(out[10..][0..msg.data.len], msg.data);
                socket.send(io, &client.?, out[0 .. 10 + msg.data.len]) catch {};
                if (left) |*n| {
                    n.* -= 1;
                    if (n.* == 0) return;
                }
            }
        }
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
    // Large enough not to be what limits the benchmarks.
    var buf: [64 * 1024]u8 = undefined;
    var w = to.writer(io, &.{});
    while (true) {
        var data: [1][]u8 = .{&buf};
        const n = from.read(io, &data) catch break;
        if (n == 0) break;
        w.interface.writeAll(buf[0..n]) catch break;
    }
    to.shutdown(io, .send) catch {};
}
