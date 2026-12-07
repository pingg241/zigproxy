//! Turns the signals that control a running proxy into events the main
//! loop waits for: stop (SIGINT, SIGTERM, Ctrl+C) and reload (SIGHUP).

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const posix = std.posix;

pub const Event = enum { stop, reload };

const stop_bit = 1;
const reload_bit = 2;

/// Bits of events not yet handled. The handlers only set a bit and wake
/// the waiter, both of which are safe in a signal handler.
var pending: std.atomic.Value(u32) = .init(0);
var waker: Io = undefined;

pub fn install(io: Io) void {
    waker = io;
    if (builtin.os.tag == .windows) {
        _ = SetConsoleCtrlHandler(onConsoleEvent, .TRUE);
        return;
    }
    const action: posix.Sigaction = .{
        .handler = .{ .handler = onSignal },
        .mask = posix.sigemptyset(),
        .flags = posix.SA.RESTART,
    };
    for ([_]posix.SIG{ .INT, .TERM, .HUP }) |sig| posix.sigaction(sig, &action, null);
}

/// Blocks until the next event; a stop wins over a reload.
pub fn wait(io: Io) Event {
    while (true) {
        const bits = pending.swap(0, .acquire);
        if (bits & stop_bit != 0) return .stop;
        if (bits & reload_bit != 0) return .reload;
        io.futexWaitUncancelable(u32, &pending.raw, 0);
    }
}

/// Delivers an event as if a signal had: the program's own way to stop.
pub fn request(event: Event) void {
    raise(switch (event) {
        .stop => stop_bit,
        .reload => reload_bit,
    });
}

fn raise(bit: u32) void {
    _ = pending.fetchOr(bit, .release);
    waker.futexWake(u32, &pending.raw, 1);
}

fn onSignal(sig: posix.SIG) callconv(.c) void {
    raise(if (sig == .HUP) reload_bit else stop_bit);
}

const BOOL = std.os.windows.BOOL;
extern "kernel32" fn SetConsoleCtrlHandler(
    handler: ?*const fn (u32) callconv(.winapi) BOOL,
    add: BOOL,
) callconv(.winapi) BOOL;

fn onConsoleEvent(_: u32) callconv(.winapi) BOOL {
    raise(stop_bit);
    return .TRUE;
}

test "signals become events, and a stop wins over a reload" {
    const io = std.testing.io;
    install(io);
    if (builtin.os.tag != .windows) {
        try posix.raise(.HUP);
        try std.testing.expectEqual(Event.reload, wait(io));
    }
    raise(reload_bit);
    raise(stop_bit);
    try std.testing.expectEqual(Event.stop, wait(io));
}
