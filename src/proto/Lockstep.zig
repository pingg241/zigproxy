//! A scripted proxy for handshake tests that enforces turn-taking.
//!
//! Each step is what the client must have sent (and flushed) by the time it
//! asks for the step's reply. Bytes written ahead of their turn, or not
//! flushed before reading, fail the step: this catches clients that pipeline
//! requests a strict server would not accept.

const Lockstep = @This();

const std = @import("std");
const Io = std.Io;

pub const Step = struct { expect: []const u8, reply: []const u8 };

steps: []const Step,
step: usize = 0,
replied: usize = 0,
sent: [1024]u8 = undefined,
sent_len: usize = 0,
/// Start of what the current step's client bytes are compared from.
checked: usize = 0,
/// Set when the client broke turn.
violation: ?struct { step: usize, sent: []const u8 } = null,
reader_buf: [64]u8 = undefined,
writer_buf: [64]u8 = undefined,
reader: Io.Reader,
writer: Io.Writer,

pub fn init(ls: *Lockstep, steps: []const Step) void {
    ls.* = .{
        .steps = steps,
        .reader = .{ .vtable = &.{ .stream = stream }, .buffer = &ls.reader_buf, .seek = 0, .end = 0 },
        .writer = .{ .vtable = &.{ .drain = drain }, .buffer = &ls.writer_buf },
    };
}

/// Fails unless every step was played and every byte sent was expected.
pub fn expectDone(ls: *const Lockstep) !void {
    if (ls.violation) |v| {
        std.debug.print("step {d}: client had sent {any}\n", .{ v.step, v.sent });
        return error.TestUnexpectedResult;
    }
    try std.testing.expectEqual(ls.steps.len, ls.step);
    try std.testing.expectEqualSlices(u8, &.{}, ls.sent[ls.checked..ls.sent_len]);
    try std.testing.expectEqual(@as(usize, 0), ls.writer.end); // nothing left unflushed
}

fn stream(r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
    const ls: *Lockstep = @alignCast(@fieldParentPtr("reader", r));
    if (ls.step == ls.steps.len) return error.EndOfStream;
    const step = ls.steps[ls.step];
    if (ls.replied == 0) {
        const sent = ls.sent[ls.checked..ls.sent_len];
        if (!std.mem.eql(u8, sent, step.expect)) {
            ls.violation = .{ .step = ls.step, .sent = sent };
            return error.ReadFailed;
        }
        ls.checked = ls.sent_len;
    }
    const rest = step.reply[ls.replied..];
    const n = try w.write(rest[0..limit.minInt(rest.len)]);
    ls.replied += n;
    if (ls.replied == step.reply.len) {
        ls.step += 1;
        ls.replied = 0;
    }
    return n;
}

fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
    const ls: *Lockstep = @alignCast(@fieldParentPtr("writer", w));
    try ls.store(w.buffered());
    w.end = 0;
    var n: usize = 0;
    for (data[0 .. data.len - 1]) |d| {
        try ls.store(d);
        n += d.len;
    }
    for (0..splat) |_| {
        try ls.store(data[data.len - 1]);
        n += data[data.len - 1].len;
    }
    return n;
}

fn store(ls: *Lockstep, bytes: []const u8) Io.Writer.Error!void {
    if (ls.sent_len + bytes.len > ls.sent.len) return error.WriteFailed;
    @memcpy(ls.sent[ls.sent_len..][0..bytes.len], bytes);
    ls.sent_len += bytes.len;
}

test "a client that writes ahead of its turn is caught" {
    var ls: Lockstep = undefined;
    ls.init(&.{ .{ .expect = "hello", .reply = "ok" }, .{ .expect = "more", .reply = "" } });
    try ls.writer.writeAll("hellomore");
    try ls.writer.flush();
    try std.testing.expectError(error.ReadFailed, ls.reader.takeArray(2));
    try std.testing.expect(ls.violation != null);
}

test "an unflushed request is not seen" {
    var ls: Lockstep = undefined;
    ls.init(&.{.{ .expect = "hi", .reply = "yo" }});
    try ls.writer.writeAll("hi");
    try std.testing.expectError(error.ReadFailed, ls.reader.takeArray(2));
}
