//! Opening the far side of a relayed connection, as a rule's verdict says.

const std = @import("std");
const Io = std.Io;
const net = Io.net;
const core = @import("core");
const proto = @import("proto");
const timing = @import("timing.zig");

const Config = core.Config;
const pattern = core.pattern;

pub const Upstream = struct {
    stream: net.Stream,
    /// Bytes the destination sent before the handshake finished (a server
    /// that speaks first); they belong to the application.
    early: []const u8,

    pub fn close(u: Upstream, io: Io) void {
        u.stream.close(io);
    }
};

pub const Error = error{ Blocked, InvalidProxyHost, ConcurrencyUnavailable } ||
    net.HostName.ConnectError ||
    proto.tunnel.HandshakeError ||
    net.Stream.Reader.Error ||
    net.Stream.Writer.Error ||
    error{EndOfStream};

/// `dial`, given up on after `timeout`.
pub fn dialWithin(io: Io, timeout: Io.Duration, verdict: Config.Verdict, flow: core.rule.Flow, buffer: []u8) Error!Upstream {
    return within(io, timeout, Upstream, timedDial, .{ io, verdict, flow, buffer }, Upstream.close);
}

fn timedDial(io: Io, verdict: Config.Verdict, flow: core.rule.Flow, buffer: []u8) Error!Upstream {
    const start = timing.now(io);
    defer timing.since(io, .dial_connect, start);
    return dial(io, verdict, flow, buffer);
}

/// Runs `f(args)` against a timer. The whole attempt (resolving,
/// connecting, every handshake) races one timer, and the loser is
/// canceled: no socket operation needs a timeout of its own. A result that
/// arrives as the race is torn down goes to `discard`. When the race cannot
/// be run, nothing is attempted rather than attempted without a deadline.
pub fn within(
    io: Io,
    timeout: Io.Duration,
    comptime T: type,
    comptime f: anytype,
    args: std.meta.ArgsTuple(@TypeOf(f)),
    comptime discard: fn (T, Io) void,
) (ErrorOf(f) || error{ Timeout, ConcurrencyUnavailable } || Io.Cancelable)!T {
    const Race = union(enum) {
        done: ErrorOf(f)!T,
        expired: Io.Cancelable!void,
    };
    var slots: [2]Race = undefined;
    var race: Io.Select(Race) = .init(io, &slots);
    defer while (race.cancel()) |late| switch (late) {
        .done => |r| if (r) |v| discard(v, io) else |_| {},
        .expired => {},
    };
    try race.concurrent(.expired, Io.sleep, .{ io, timeout, .awake });
    try race.concurrent(.done, f, args);
    return switch (try race.await()) {
        .done => |r| r,
        .expired => error.Timeout,
    };
}

fn ErrorOf(comptime f: anytype) type {
    return @typeInfo(@typeInfo(@TypeOf(f)).@"fn".return_type.?).error_union.error_set;
}

/// `buffer` holds handshake replies, and afterwards any early bytes.
pub fn dial(io: Io, verdict: Config.Verdict, flow: core.rule.Flow, buffer: []u8) Error!Upstream {
    switch (verdict) {
        .block => return error.Blocked,
        .direct => return .{ .stream = try connect(io, .{ .address = pattern.toAddress(flow.dst, flow.port) }), .early = &.{} },
        .proxy => |p| {
            const s = try connect(io, try .of(p.hops[0].host, p.hops[0].port));
            errdefer s.close(io);

            var reader = s.reader(io, buffer);
            var out: [1024]u8 = undefined;
            var writer = s.writer(io, &out);
            const target: proto.Target = if (p.send_domain and flow.host != null)
                .{ .name = .{ .host = flow.host.?, .port = flow.port } }
            else
                .{ .ip = .{ .ip = flow.dst, .port = flow.port } };

            proto.open(&reader.interface, &writer.interface, p.hops, target) catch |err| return switch (err) {
                error.ReadFailed => reader.err.?,
                error.WriteFailed => writer.err.?,
                else => |e| e,
            };
            return .{ .stream = s, .early = reader.interface.buffered() };
        },
    }
}

/// Where to connect: an address, or a name to resolve and race.
pub const Peer = union(enum) {
    address: net.IpAddress,
    name: struct { host: net.HostName, port: u16 },

    pub fn of(host: []const u8, port: u16) error{InvalidProxyHost}!Peer {
        if (pattern.parseIp(host)) |ip| return .{ .address = pattern.toAddress(ip, port) };
        return .{ .name = .{ .host = net.HostName.init(host) catch return error.InvalidProxyHost, .port = port } };
    }
};

pub fn connect(io: Io, peer: Peer) net.HostName.ConnectError!net.Stream {
    const options: net.IpAddress.ConnectOptions = .{ .mode = .stream };
    return switch (peer) {
        .address => |a| a.connect(io, options),
        .name => |n| n.host.connect(io, n.port, options),
    };
}

test "without concurrency the dial is refused, not run without a deadline" {
    const gpa = std.testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{ .concurrent_limit = .nothing });
    defer threaded.deinit();
    var buffer: [64]u8 = undefined;
    const flow: core.rule.Flow = .{ .transport = .tcp, .dst = pattern.parseIp("127.0.0.1").?, .port = 9 };
    try std.testing.expectError(
        error.ConcurrencyUnavailable,
        dialWithin(threaded.io(), .fromSeconds(1), .direct, flow, &buffer),
    );
}
