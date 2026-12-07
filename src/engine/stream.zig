//! The byte pump that joins two streams.
//!
//! Timeouts here never depend on a socket operation supporting one: the pump
//! watches for silence itself and cancels the copies, which every `Io`
//! implementation must support.

const std = @import("std");
const Io = std.Io;
const net = Io.net;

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

    fn quietFor(c: *const Counters, io: Io) i64 {
        return now(io) - c.last_active_ms.load(.monotonic);
    }
};

fn now(io: Io) i64 {
    return Io.Clock.awake.now(io).toMilliseconds();
}

/// Copies `app` -> `remote` and `remote` -> `app` until both directions end,
/// passing half-closes through. Returns early, canceling both copies, when
/// either direction fails or neither has moved a byte for `idle`.
pub fn pump(io: Io, app: net.Stream, remote: net.Stream, idle: Io.Duration, counters: *Counters) void {
    var live: Live = .{};
    counters.touch(io);
    var up = io.concurrent(copy, .{ io, app, remote, &counters.sent, counters, &live, Live.up }) catch return;
    defer up.cancel(io);
    var down = io.concurrent(copy, .{ io, remote, app, &counters.received, counters, &live, Live.down }) catch return;
    defer down.cancel(io);
    live.wait(io, counters, idle.toMilliseconds());
}

/// Which directions are still copying, as bits a waiter can sleep on.
const Live = struct {
    bits: std.atomic.Value(u32) = .init(up | down),

    const up: u32 = 1;
    const down: u32 = 2;

    fn end(l: *Live, io: Io, mask: u32) void {
        _ = l.bits.fetchAnd(~mask, .release);
        io.futexWake(u32, &l.bits.raw, 1);
    }

    /// Returns once no direction is live, or after `idle_ms` of silence.
    fn wait(l: *Live, io: Io, c: *const Counters, idle_ms: i64) void {
        while (true) {
            const bits = l.bits.load(.acquire);
            const left = idle_ms - c.quietFor(io);
            if (bits == 0 or left <= 0) return;
            const timeout: Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(left), .clock = .awake } };
            io.futexWaitTimeout(u32, &l.bits.raw, bits, timeout) catch return;
        }
    }
};

fn copy(io: Io, from: net.Stream, to: net.Stream, total: *std.atomic.Value(u64), c: *Counters, live: *Live, mask: u32) void {
    var buf: [32 * 1024]u8 = undefined;
    while (true) {
        var data: [1][]u8 = .{&buf};
        const n = from.read(io, &data) catch return live.end(io, Live.up | Live.down);
        if (n == 0) break;
        writeAll(io, to, buf[0..n]) catch return live.end(io, Live.up | Live.down);
        _ = total.fetchAdd(n, .monotonic);
        c.touch(io);
    }
    // Orderly end of this direction: tell the other side, keep the reverse open.
    to.shutdown(io, .send) catch {};
    live.end(io, mask);
}
