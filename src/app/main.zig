//! zigproxy: send chosen applications' traffic through proxies, by rule.

const builtin = @import("builtin");
const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const core = @import("core");
const engine = @import("engine");
const platform = @import("platform");
const options = @import("options");
const signals = @import("signals.zig");
const Control = @import("control.zig");

const Config = core.Config;
const Engine = engine.Engine;
const Relay = engine.Relay;
const Interceptor = platform.Interceptor;

const log = std.log.scoped(.zigproxy);

pub const std_options: std.Options = .{ .log_level = .info };

const usage =
    \\usage: zigproxy run <config.json> [--scope <processes>] [--control <port>]
    \\                    [--control-token <file>]
    \\       zigproxy check <config.json>
    \\       zigproxy version
    \\
    \\  run      intercept and route traffic until stopped (Ctrl+C, SIGTERM);
    \\           SIGHUP reloads the configuration
    \\  check    validate a configuration and summarize it
    \\  --scope  only intercept these processes (Linux: a cgroup v2 directory;
    \\           Windows: a process name or path pattern, as in rules;
    \\           macOS: a user name or number)
    \\  --control        serve the control interface (used by the desktop
    \\                   app) on 127.0.0.1:<port>
    \\  --control-token  read its access token from this file (32 hex
    \\                   digits); without it, a random token is printed
    \\
;

const Run = struct { config: []const u8, scope: ?[]const u8 = null, control: ?u16 = null, control_token: ?[]const u8 = null };

const Command = union(enum) {
    run: Run,
    check: []const u8,
    version,

    fn parse(args: []const [:0]const u8) ?Command {
        if (args.len < 2) return null;
        const verb = args[1];
        if (std.mem.eql(u8, verb, "version")) return if (args.len == 2) .version else null;
        if (args.len < 3) return null;
        if (std.mem.eql(u8, verb, "check")) return if (args.len == 3) .{ .check = args[2] } else null;
        if (!std.mem.eql(u8, verb, "run")) return null;
        var cmd: Command = .{ .run = .{ .config = args[2] } };
        var rest = args[3..];
        while (rest.len > 0) : (rest = rest[2..]) {
            if (rest.len < 2) return null;
            if (std.mem.eql(u8, rest[0], "--scope")) {
                cmd.run.scope = rest[1];
            } else if (std.mem.eql(u8, rest[0], "--control")) {
                cmd.run.control = std.fmt.parseInt(u16, rest[1], 10) catch return null;
            } else if (std.mem.eql(u8, rest[0], "--control-token")) {
                cmd.run.control_token = rest[1];
            } else return null;
        }
        return cmd;
    }
};

pub fn main(init: std.process.Init) !u8 {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const command = Command.parse(args) orelse {
        std.debug.print("{s}", .{usage});
        return 2;
    };
    switch (command) {
        .version => std.debug.print("zigproxy {s}\n", .{options.version}),
        .check => |path| {
            var config = load(init.gpa, init.io, path, null) orelse return 1;
            defer config.deinit();
            std.debug.print("{s}: {d} proxies, {d} rules{s}{s}\n", .{
                path,
                config.proxies.len,
                config.rules.len,
                if (config.usesNames()) ", matches host names" else "",
                if (config.usesLoopback()) ", intercepts loopback" else "",
            });
        },
        .run => |r| runIo(init, r) catch |err| {
            log.err("{t}", .{err});
            return 1;
        },
    }
    return 0;
}

/// Reads and validates a configuration, explaining any problem on stderr
/// and, given one, in `why`.
fn load(gpa: Allocator, io: Io, path: []const u8, why: ?*Config.Diagnostic) ?Config {
    var diag: Config.Diagnostic = .{};
    const d = why orelse &diag;
    const json = Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(1 << 20)) catch |err| {
        log.err("{s}: {t}", .{ path, err });
        d.len = if (std.fmt.bufPrint(&d.buf, "{s}: {t}", .{ path, err })) |m| m.len else |_| 0;
        return null;
    };
    defer gpa.free(json);
    const config = Config.parse(gpa, json, d) catch |err| {
        if (err != error.InvalidConfig) d.len = if (std.fmt.bufPrint(&d.buf, "{t}", .{err})) |m| m.len else |_| 0;
        log.err("{s}: {s}", .{ path, d.message() });
        return null;
    };
    for (0..config.rules.len) |i| if (config.fallsBackForUdp(i)) log.warn(
        "{s}: rule {d} sends UDP to a proxy that cannot carry it (only a single SOCKS5 proxy can); {s}",
        .{ path, i + 1, switch (config.udp_fallback) {
            .block => "that UDP is blocked so that none leaks around the proxy. " ++ Config.udp_direct_hint,
            .direct => "that UDP is sent direct, around the proxy (\"udp_fallback\": \"direct\")",
        } },
    );
    return config;
}

/// Windows commits the whole of a new thread's initial stack size, while
/// other systems only reserve it. Each connection through the relay takes
/// about three threads, and with the default 16 MiB each the system's commit
/// limit stopped the relay at around 500 connections. Stacks still grow on
/// demand up to the reservation the executable sets.
const windows_stack_commit = 256 * 1024;

fn runIo(init: std.process.Init, r: Run) !void {
    if (builtin.os.tag != .windows) return run(init.gpa, init.io, r);
    var threaded: Io.Threaded = .init(init.gpa, .{
        .stack_size = windows_stack_commit,
        .argv0 = .init(init.minimal.args),
        .environ = init.minimal.environ,
    });
    defer threaded.deinit();
    return run(init.gpa, threaded.io(), r);
}

fn run(gpa: Allocator, io: Io, r: Run) !void {
    const path = r.config;
    const scope = r.scope;
    signals.install(io);
    const config = load(gpa, io, path, null) orelse return error.InvalidConfig;
    const loopback = config.usesLoopback();
    const port = config.relay.tcp_port;
    const e = Engine.create(gpa, io, config) catch |err| {
        var c = config;
        c.deinit();
        return err;
    };
    defer e.destroy();

    var listener = try Relay.listen(io, port, Interceptor.relay_bind);
    defer listener.deinit(io);
    var interceptor: Interceptor = try .init(io, .{
        .relay_port = listener.port(),
        .relay_v6 = listener.v6 != null,
        .loopback = loopback,
        .scope = scope,
    });
    defer interceptor.deinit(io);
    var relay: Relay = .{ .engine = e, .origins = interceptor.origins() };
    var datagrams: Interceptor.UdpRelay = .init(gpa, e, interceptor.replies());
    defer datagrams.deinit(io);

    // Declared before the tasks, so they end before these go.
    var token: ?[32]u8 = null;
    if (r.control_token) |file| token = Control.readToken(gpa, io, file) catch |err| {
        log.err("{s}: {t} (expected 32 hexadecimal digits)", .{ file, err });
        return err;
    };
    var control: Control = .init(gpa, io, e, path, scope, listener.port(), token, forward);
    var control_server: ?Io.net.Server = null;
    defer if (control_server) |*s| s.deinit(io);

    var tasks: Io.Group = .init;
    defer tasks.cancel(io);
    try tasks.concurrent(io, Relay.run, .{ &relay, io, &listener });
    var failed: std.atomic.Value(bool) = .init(false);
    try tasks.concurrent(io, supervised(Interceptor), .{ &interceptor, io, e, &datagrams, &failed });
    log.info("relaying on port {d}", .{listener.port()});

    if (r.control) |control_port| {
        control_server = try control.listen(io, control_port);
        try tasks.concurrent(io, Control.run, .{ &control, io, &control_server.? });
        if (token == null)
            log.info("control interface on 127.0.0.1:{d}, token {s}", .{ control.port, control.token })
        else
            log.info("control interface on 127.0.0.1:{d}", .{control.port});
    }

    while (signals.wait(io) == .reload) {
        const failure = reload(gpa, io, path, e, &interceptor, port);
        control.noteReload(io, if (failure) |*f| f.message() else null);
    }
    if (failed.load(.acquire)) return error.InterceptionFailed;
    log.info("stopping", .{});
}

/// Runs an interceptor's ongoing work. If interception fails (the platform
/// logs why), the program stops: going on would look like protection while
/// traffic flows uninspected.
fn supervised(comptime I: type) fn (*I, Io, *Engine, *I.UdpRelay, *std.atomic.Value(bool)) Io.Cancelable!void {
    return struct {
        fn run(interceptor: *I, io: Io, e: *Engine, datagrams: *I.UdpRelay, failed: *std.atomic.Value(bool)) Io.Cancelable!void {
            interceptor.run(io, e, datagrams) catch |err| {
                if (err == error.Canceled) return error.Canceled;
                failed.store(true, .release);
                signals.request(.stop);
            };
        }
    }.run;
}

/// Hands the control interface's requests to the main loop, as signals would.
fn forward(event: Control.Event) void {
    signals.request(switch (event) {
        .stop => .stop,
        .reload => .reload,
    });
}

/// Reloads the configuration; on failure, returns why.
fn reload(gpa: Allocator, io: Io, path: []const u8, e: *Engine, interceptor: *Interceptor, port: u16) ?Config.Diagnostic {
    var why: Config.Diagnostic = .{};
    const config = load(gpa, io, path, &why) orelse {
        log.warn("reload: keeping the running configuration", .{});
        return why;
    };
    if (apply(e, interceptor, config, port)) {
        log.info("reloaded {s}", .{path});
        return null;
    }
    why.len = if (std.fmt.bufPrint(&why.buf, "the new configuration could not be applied (see the log)", .{})) |m| m.len else |_| 0;
    return why;
}

/// Applies a new configuration to connections made from now on, entirely
/// or not at all: one that cannot be applied is reported, freed, and the
/// running configuration kept.
fn apply(e: *Engine, interceptor: anytype, config: Config, port: u16) bool {
    if (config.relay.tcp_port != port) log.warn("reload: the relay port only changes on restart", .{});
    const loopback = config.usesLoopback();
    const staged = e.stage(config) catch |err| {
        var c = config;
        c.deinit();
        log.warn("reload: {t}; keeping the running configuration", .{err});
        return false;
    };
    // The last step that can fail; committing cannot.
    interceptor.setLoopback(loopback) catch |err| {
        e.discard(staged);
        log.warn("reload: {t}; keeping the running configuration", .{err});
        return false;
    };
    e.commit(staged);
    return true;
}

test "a failed interceptor stops the program" {
    const t = std.testing;
    t.log_level = .err;
    const Failing = struct {
        const UdpRelay = engine.UdpRelay(void);
        fn run(_: *@This(), _: Io, _: *Engine, _: *UdpRelay) error{ InterceptionFailed, Canceled }!void {
            return error.InterceptionFailed;
        }
    };
    var diag: Config.Diagnostic = .{};
    const e = try Engine.create(t.allocator, t.io, try .parse(t.allocator, "{}", &diag));
    defer e.destroy();
    signals.install(t.io);
    var failing: Failing = .{};
    var failed: std.atomic.Value(bool) = .init(false);
    var datagrams: Failing.UdpRelay = undefined;
    try supervised(Failing)(&failing, t.io, e, &datagrams, &failed);
    try t.expect(failed.load(.acquire));
    try t.expectEqual(signals.Event.stop, signals.wait(t.io));
}

test "a reload applies entirely or not at all" {
    const t = std.testing;
    t.log_level = .err;
    const Fake = struct {
        fail: bool,
        loopback: bool = false,
        fn setLoopback(f: *@This(), on: bool) error{BpfFailed}!void {
            if (f.fail) return error.BpfFailed;
            f.loopback = on;
        }
    };
    var diag: Config.Diagnostic = .{};
    const e = try Engine.create(t.allocator, t.io, try .parse(t.allocator, "{}", &diag));
    defer e.destroy();
    const local = "{\"rules\":[{\"action\":\"block\",\"localhost\":true}]}";

    var failing: Fake = .{ .fail = true };
    try t.expect(!apply(e, &failing, try .parse(t.allocator, local, &diag), 24010));
    try t.expectEqual(0, e.current.config.rules.len);

    var working: Fake = .{ .fail = false };
    try t.expect(apply(e, &working, try .parse(t.allocator, local, &diag), 24010));
    try t.expectEqual(1, e.current.config.rules.len);
    try t.expect(working.loopback);
}

test "command line" {
    const t = std.testing;
    try t.expectEqual(Command.version, Command.parse(&.{ "zigproxy", "version" }).?);
    try t.expectEqualStrings("a.json", Command.parse(&.{ "zigproxy", "check", "a.json" }).?.check);
    const r = Command.parse(&.{ "zigproxy", "run", "a.json", "--scope", "/sys/fs/cgroup/x" }).?.run;
    try t.expectEqualStrings("a.json", r.config);
    try t.expectEqualStrings("/sys/fs/cgroup/x", r.scope.?);
    try t.expectEqual(null, Command.parse(&.{ "zigproxy", "run", "a.json", "--scope" }));
    const u = Command.parse(&.{ "zigproxy", "run", "a.json", "--control", "7080", "--scope", "x", "--control-token", "t.txt" }).?.run;
    try t.expectEqual(7080, u.control.?);
    try t.expectEqualStrings("x", u.scope.?);
    try t.expectEqualStrings("t.txt", u.control_token.?);
    try t.expectEqual(null, Command.parse(&.{ "zigproxy", "run", "a.json", "--control", "port" }));
    try t.expectEqual(null, Command.parse(&.{ "zigproxy", "run", "a.json", "--frob", "1" }));
    try t.expectEqual(null, Command.parse(&.{ "zigproxy", "check" }));
    try t.expectEqual(null, Command.parse(&.{ "zigproxy", "frobnicate", "x" }));
    try t.expectEqual(null, Command.parse(&.{"zigproxy"}));
}

test {
    _ = signals;
}
