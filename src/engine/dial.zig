//! Opening the far side of a relayed connection, as a rule's verdict says.

const std = @import("std");
const Io = std.Io;
const net = Io.net;
const core = @import("core");
const proto = @import("proto");
const stream = @import("stream.zig");

const Config = core.Config;
const pattern = core.pattern;

pub const Upstream = struct {
    stream: net.Stream,
    /// Bytes the destination sent before the handshake finished (a server
    /// that speaks first); they belong to the application.
    early: []const u8,
};

pub const Error = error{ Blocked, InvalidProxyHost } ||
    net.HostName.ConnectError ||
    proto.tunnel.HandshakeError ||
    stream.ReadError ||
    net.Stream.Writer.Error ||
    error{EndOfStream};

/// `buffer` holds handshake replies, and afterwards any early bytes.
pub fn dial(io: Io, verdict: Config.Verdict, flow: core.rule.Flow, timeout: Io.Timeout, buffer: []u8) Error!Upstream {
    const deadline = timeout.toDeadline(io);
    switch (verdict) {
        .block => return error.Blocked,
        .direct => return .{
            .stream = try connect(io, .{ .address = pattern.toAddress(flow.dst, flow.port) }, deadline),
            .early = &.{},
        },
        .proxy => |p| {
            const s = try connect(io, try .of(p.hops[0].host, p.hops[0].port), deadline);
            errdefer s.close(io);

            var reader: stream.DeadlineReader = .init(io, s, buffer, deadline);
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

    fn open(peer: Peer, io: Io) net.HostName.ConnectError!net.Stream {
        const options: net.IpAddress.ConnectOptions = .{ .mode = .stream };
        return switch (peer) {
            .address => |a| a.connect(io, options),
            .name => |n| n.host.connect(io, n.port, options),
        };
    }
};

/// Connects to `peer`, giving up at `deadline`. The connect races a timer
/// rather than relying on `ConnectOptions.timeout`, which not every `Io`
/// implements; without spare concurrency it falls back to the OS timeout.
pub fn connect(io: Io, peer: Peer, deadline: Io.Timeout) net.HostName.ConnectError!net.Stream {
    if (deadline == .none) return peer.open(io);
    const Race = union(enum) {
        connected: net.HostName.ConnectError!net.Stream,
        expired: Io.Cancelable!void,
    };
    var slots: [2]Race = undefined;
    var race: Io.Select(Race) = .init(io, &slots);
    // A connect that lands while the race is torn down is closed, not leaked.
    defer while (race.cancel()) |late| switch (late) {
        .connected => |r| if (r) |s| s.close(io) else |_| {},
        .expired => {},
    };
    race.concurrent(.connected, Peer.open, .{ peer, io }) catch return peer.open(io);
    race.concurrent(.expired, Io.Timeout.sleep, .{ deadline, io }) catch {};
    return switch (try race.await()) {
        .connected => |r| r,
        .expired => error.Timeout,
    };
}
