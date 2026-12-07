//! Socket reads with deadlines, and the byte pump that joins two streams.

const std = @import("std");
const Io = std.Io;
const net = Io.net;

pub const ReadError = Io.Operation.NetRead.Error || Io.OperateTimeoutError;

/// Reads what is available, at least one byte; 0 means the peer finished sending.
pub fn readSome(io: Io, stream: net.Stream, buf: []u8, timeout: Io.Timeout) ReadError!usize {
    var data: [1][]u8 = .{buf};
    const result = try io.operateTimeout(.{ .net_read = .{ .socket_handle = stream.socket.handle, .data = &data } }, timeout);
    return (try result.net_read).data_len;
}

/// An `Io.Reader` over a stream in which every read must finish by one
/// deadline: a proxy handshake either completes in time or fails.
pub const DeadlineReader = struct {
    io: Io,
    stream: net.Stream,
    deadline: Io.Timeout,
    err: ?ReadError = null,
    interface: Io.Reader,

    pub fn init(io: Io, stream: net.Stream, buffer: []u8, timeout: Io.Timeout) DeadlineReader {
        return .{
            .io = io,
            .stream = stream,
            .deadline = timeout.toDeadline(io),
            .interface = .{ .vtable = &.{ .stream = streamImpl }, .buffer = buffer, .seek = 0, .end = 0 },
        };
    }

    fn streamImpl(r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        const self: *DeadlineReader = @alignCast(@fieldParentPtr("interface", r));
        const dest = limit.slice(try w.writableSliceGreedy(1));
        const n = readSome(self.io, self.stream, dest, self.deadline) catch |e| {
            self.err = e;
            return error.ReadFailed;
        };
        if (n == 0) return error.EndOfStream;
        w.advance(n);
        return n;
    }
};

/// Writes all of `bytes` to `stream`.
pub fn writeAll(io: Io, stream: net.Stream, bytes: []const u8) Io.Writer.Error!void {
    var w = stream.writer(io, &.{});
    return w.interface.writeAll(bytes);
}

/// Byte counters and the time of the last transfer in either direction,
/// updated by a pump and readable from other threads.
pub const Counters = struct {
    sent: std.atomic.Value(u64) = .init(0),
    received: std.atomic.Value(u64) = .init(0),
    last_active_ms: std.atomic.Value(i64) = .init(0),

    fn touch(c: *Counters, io: Io) void {
        c.last_active_ms.store(now(io), .monotonic);
    }
};

fn now(io: Io) i64 {
    return Io.Clock.awake.now(io).toMilliseconds();
}

/// Copies `app` -> `remote` and `remote` -> `app` until both directions end,
/// passing half-closes through. When neither direction has moved a byte for
/// `idle`, or either fails, both are torn down.
pub fn pump(io: Io, app: net.Stream, remote: net.Stream, idle: Io.Duration, counters: *Counters) void {
    counters.touch(io);
    var upstream = io.concurrent(copy, .{ io, app, remote, idle, counters, &counters.sent }) catch {
        abort(io, app, remote); // no concurrency available: nothing sensible to do
        return;
    };
    copy(io, remote, app, idle, counters, &counters.received);
    upstream.await(io);
}

fn copy(io: Io, from: net.Stream, to: net.Stream, idle: Io.Duration, c: *Counters, counter: *std.atomic.Value(u64)) void {
    var buf: [32 * 1024]u8 = undefined;
    while (true) {
        const n = readSome(io, from, &buf, .{ .duration = .{ .raw = idle, .clock = .awake } }) catch |err| switch (err) {
            // Quiet this way; fine as long as the other direction is busy.
            error.Timeout => if (now(io) - c.last_active_ms.load(.monotonic) < idle.toMilliseconds()) continue else return abort(io, from, to),
            else => return abort(io, from, to),
        };
        if (n == 0) break;
        writeAll(io, to, buf[0..n]) catch return abort(io, from, to);
        _ = counter.fetchAdd(n, .monotonic);
        c.touch(io);
    }
    // Orderly end of this direction: tell the other side, keep the reverse open.
    to.shutdown(io, .send) catch {};
}

/// Unblocks both directions so the pump finishes.
fn abort(io: Io, a: net.Stream, b: net.Stream) void {
    a.shutdown(io, .both) catch {};
    b.shutdown(io, .both) catch {};
}
