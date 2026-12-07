//! End to end, with real interception: a helper process connects to mock
//! servers by their real addresses; the platform sends it to the relay,
//! which routes it by the rules. The relay and the mocks run in this
//! process, which is never intercepted. Only the helper is in scope: on
//! Linux it joins a private cgroup, on Windows it is named by its
//! executable. Needs root or administrator: skipped without, or failed
//! when built with -De2e-required (as in CI).

const builtin = @import("builtin");
const std = @import("std");
const Io = std.Io;
const net = Io.net;
const linux = std.os.linux;
const testing = std.testing;
const core = @import("core");
const engine = @import("engine");
const mock = @import("mock");
const options = @import("e2e");
const client_path = options.client;
const Interceptor = switch (builtin.os.tag) {
    .linux => @import("linux/Interceptor.zig"),
    .windows => @import("windows/Interceptor.zig"),
    else => @compileError("no interceptor"),
};

const Relay = engine.Relay;

/// Holds back origin lookups until `want` connections have been accepted,
/// so tests can have several connections waiting at once.
const Gate = struct {
    inner: Relay.Origins,
    want: u32 = 1,
    arrived: std.atomic.Value(u32) = .init(0),

    fn lookup(ptr: *anyopaque, io: Io, peer: net.IpAddress, exe_buf: []u8) ?Relay.Origin {
        const g: *Gate = @ptrCast(@alignCast(ptr));
        _ = g.arrived.fetchAdd(1, .acq_rel);
        io.futexWake(u32, &g.arrived.raw, std.math.maxInt(u32));
        while (true) {
            const n = g.arrived.load(.acquire);
            if (n >= g.want) break;
            const timeout: Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } };
            io.futexWaitTimeout(u32, &g.arrived.raw, n, timeout) catch return null;
        }
        return g.inner.lookup(io, peer, exe_buf);
    }
};

/// The processes intercepted: only the helper.
const Scope = switch (builtin.os.tag) {
    .linux => struct {
        buf: [std.fs.max_path_bytes]u8,
        path: []const u8,

        fn create(s: *Scope, io: Io) !void {
            if (linux.geteuid() != 0) return unprivileged();
            var root_buf: [std.fs.max_path_bytes]u8 = undefined;
            const root = try Interceptor.cgroup2Root(io, &root_buf);
            s.path = try std.fmt.bufPrint(&s.buf, "{s}/zigproxy-e2e-{d}", .{ root, linux.getpid() });
            Io.Dir.cwd().createDir(io, s.path, .default_dir) catch |err| switch (err) {
                error.PathAlreadyExists => {},
                else => |e| return e,
            };
        }

        fn destroy(s: *Scope, io: Io) void {
            Io.Dir.cwd().deleteDir(io, s.path) catch {};
        }

        /// The interceptor's scope option.
        fn option(s: *const Scope) []const u8 {
            return s.path;
        }

        /// The helper's first argument.
        fn arg(s: *const Scope) []const u8 {
            return s.path;
        }
    },
    else => struct {
        fn create(_: *Scope, _: Io) !void {}
        fn destroy(_: *Scope, _: Io) void {}
        fn option(_: *const Scope) []const u8 {
            return std.fs.path.basename(client_path);
        }
        fn arg(_: *const Scope) []const u8 {
            return "-";
        }
    },
};

fn unprivileged() error{ SkipZigTest, NotPrivileged } {
    return if (options.required) error.NotPrivileged else error.SkipZigTest;
}

/// The `n`th (0 to 9) of ten local ports unlikely to be in use, different
/// for each test run, so that tests do not wait out each other's.
fn sparePort(n: u16) u16 {
    const pid: u32 = switch (builtin.os.tag) {
        .windows => std.os.windows.GetCurrentProcessId(),
        else => @intCast(linux.getpid()),
    };
    return 40000 + 10 * @as(u16, @intCast(pid % 2000)) + n;
}

const Fixture = struct {
    io: Io,
    scope: Scope,
    engine: *engine.Engine,
    listener: Relay.Listener,
    interceptor: Interceptor,
    gate: Gate,
    relay: Relay,
    datagrams: Interceptor.UdpRelay,
    tasks: Io.Group,

    /// `config` may use `$P` for a mock proxy's port.
    fn start(f: *Fixture, config_json: []const u8) !void {
        const io = testing.io;
        f.io = io;
        testing.log_level = .err;
        try f.scope.create(io);
        errdefer f.scope.destroy(io);

        var diag: core.Config.Diagnostic = .{};
        const config = core.Config.parse(testing.allocator, config_json, &diag) catch |e| {
            std.debug.print("{s}\n", .{diag.message()});
            return e;
        };
        f.engine = try .create(testing.allocator, io, config);
        errdefer f.engine.destroy();
        f.listener = try Relay.listen(io, 0, Interceptor.relay_bind);
        errdefer f.listener.deinit(io);
        f.interceptor = Interceptor.init(io, .{
            .relay_port = f.listener.port(),
            .relay_v6 = f.listener.v6 != null,
            .loopback = true,
            .scope = f.scope.option(),
        }) catch |err| return if (err == error.AccessDenied) unprivileged() else err;
        errdefer f.interceptor.deinit(io);
        f.gate = .{ .inner = f.interceptor.origins() };
        f.relay = .{ .engine = f.engine, .origins = .{ .ptr = &f.gate, .lookupFn = Gate.lookup } };
        f.datagrams = .init(testing.allocator, f.engine, f.interceptor.replies());
        errdefer f.datagrams.deinit(io);
        f.tasks = .init;
        errdefer f.tasks.cancel(io);
        try f.tasks.concurrent(io, Relay.run, .{ &f.relay, io, &f.listener });
        try f.tasks.concurrent(io, intercept, .{ &f.interceptor, io, f.engine, &f.datagrams });
    }

    /// A failure has already been logged as an error, which fails the test.
    fn intercept(it: *Interceptor, io: Io, e: *engine.Engine, datagrams: *Interceptor.UdpRelay) Io.Cancelable!void {
        it.run(io, e, datagrams) catch |err| if (err == error.Canceled) return error.Canceled;
    }

    fn stop(f: *Fixture) void {
        f.tasks.cancel(f.io);
        f.datagrams.deinit(f.io);
        f.interceptor.deinit(f.io);
        f.listener.deinit(f.io);
        f.engine.destroy();
        f.scope.destroy(f.io);
    }

    /// Starts the helper application connecting to `dst`, optionally from `src`.
    fn spawn(f: *Fixture, dst: net.IpAddress, msg: []const u8, src: ?net.IpAddress) !std.process.Child {
        var bufs: [4][64]u8 = undefined;
        var argv: [7][]const u8 = .{ client_path, f.scope.arg(), ip(&bufs[0], dst), port(&bufs[1], dst), msg, undefined, undefined };
        var argc: usize = 5;
        if (src) |s| {
            argv[5] = ip(&bufs[2], s);
            argv[6] = port(&bufs[3], s);
            argc = 7;
        }
        return std.process.spawn(f.io, .{ .argv = argv[0..argc], .stdin = .ignore, .stdout = .pipe, .stderr = .inherit });
    }

    /// Waits for the helper and returns what it received.
    fn finish(f: *Fixture, child: *std.process.Child, out: []u8) ![]const u8 {
        var reader = child.stdout.?.reader(f.io, &.{});
        const n = try reader.interface.readSliceShort(out);
        const term = try child.wait(f.io);
        try testing.expectEqual(std.process.Child.Term{ .exited = 0 }, term);
        return out[0..n];
    }

    fn roundTrip(f: *Fixture, dst: net.IpAddress, msg: []const u8, expect: []const u8) !void {
        var child = try f.spawn(dst, msg, null);
        var out: [256]u8 = undefined;
        try testing.expectEqualStrings(expect, try f.finish(&child, &out));
    }

    /// As `roundTrip`, by one datagram each way.
    fn exchange(f: *Fixture, dst: net.IpAddress, msg: []const u8, expect: []const u8) !void {
        if (!udp_intercepted) return error.SkipZigTest;
        var bufs: [2][64]u8 = undefined;
        const argv = [_][]const u8{ client_path, "udp", f.scope.arg(), ip(&bufs[0], dst), port(&bufs[1], dst), msg };
        var child = try std.process.spawn(f.io, .{ .argv = &argv, .stdin = .ignore, .stdout = .pipe, .stderr = .inherit });
        var out: [256]u8 = undefined;
        try testing.expectEqualStrings(expect, try f.finish(&child, &out));
    }
};

/// macOS carries TCP only.
const udp_intercepted = builtin.os.tag != .macos;

fn ip(buf: []u8, a: net.IpAddress) []const u8 {
    const b = a.ip4.bytes;
    return std.fmt.bufPrint(buf, "{d}.{d}.{d}.{d}", .{ b[0], b[1], b[2], b[3] }) catch unreachable;
}

fn port(buf: []u8, a: net.IpAddress) []const u8 {
    return std.fmt.bufPrint(buf, "{d}", .{a.getPort()}) catch unreachable;
}

const rules_for_client =
    \\{"rules": [{"processes": ["e2e-client*"], "localhost": true, "action": "direct"}]}
;

test "an intercepted connection reaches its destination directly" {
    var echo: mock.Echo = .{ .banner = "hello " };
    var server: mock.Echo.Running = undefined;
    try server.start(testing.io, &echo);
    defer server.stop();
    var f: Fixture = undefined;
    try f.start(rules_for_client);
    defer f.stop();
    try f.roundTrip(server.address(), "world", "hello world");
}

test "a blocked application gets nothing" {
    var echo: mock.Echo = .{ .banner = "hello " };
    var server: mock.Echo.Running = undefined;
    try server.start(testing.io, &echo);
    defer server.stop();
    var f: Fixture = undefined;
    try f.start(
        \\{"rules": [{"processes": ["e2e-client*"], "localhost": true, "action": "block"}]}
    );
    defer f.stop();
    try f.roundTrip(server.address(), "world", "");
}

test "loopback interception switches on and off while running" {
    var echo: mock.Echo = .{ .banner = "hello " };
    var server: mock.Echo.Running = undefined;
    try server.start(testing.io, &echo);
    defer server.stop();
    var f: Fixture = undefined;
    try f.start(
        \\{"rules": [{"processes": ["e2e-client*"], "localhost": true, "action": "block"}]}
    );
    defer f.stop();
    try f.interceptor.setLoopback(false);
    try f.roundTrip(server.address(), "world", "hello world"); // not intercepted
    try f.interceptor.setLoopback(true);
    try f.roundTrip(server.address(), "world", ""); // intercepted and blocked
}

test "an intercepted connection goes through a SOCKS5 proxy" {
    const io = testing.io;
    var echo: mock.Echo = .{};
    var server: mock.Echo.Running = undefined;
    try server.start(io, &echo);
    defer server.stop();
    var proxy: mock.Proxy = .{ .kind = .socks5 };
    var proxy_server: mock.Proxy.Running = undefined;
    try proxy_server.start(io, &proxy);
    defer proxy_server.stop();

    var buf: [256]u8 = undefined;
    const config = try std.fmt.bufPrint(&buf,
        \\{{"proxies": [{{"id": 1, "type": "socks5", "host": "127.0.0.1", "port": {d}}}],
        \\  "rules": [{{"processes": ["e2e-client*"], "localhost": true, "action": "proxy"}}]}}
    , .{proxy_server.address().getPort()});
    var f: Fixture = undefined;
    try f.start(config);
    defer f.stop();
    try f.roundTrip(server.address(), "via socks", "via socks");
    var target: [64]u8 = undefined;
    var expect: [64]u8 = undefined;
    try testing.expectEqualStrings(
        try std.fmt.bufPrint(&expect, "127.0.0.1:{d}", .{server.address().getPort()}),
        proxy.lastTarget(io, &target),
    );
}

test "a connection to a remote address goes through a SOCKS5 proxy" {
    // Nothing answers at this address (TEST-NET-3): the proxy sends every
    // tunnel to the echo server, so only interception can make it reply.
    const io = testing.io;
    var echo: mock.Echo = .{ .banner = "far:" };
    var server: mock.Echo.Running = undefined;
    try server.start(io, &echo);
    defer server.stop();
    var proxy: mock.Proxy = .{ .kind = .socks5, .upstream = server.address() };
    var proxy_server: mock.Proxy.Running = undefined;
    try proxy_server.start(io, &proxy);
    defer proxy_server.stop();

    var buf: [256]u8 = undefined;
    const config = try std.fmt.bufPrint(&buf,
        \\{{"proxies": [{{"id": 1, "type": "socks5", "host": "127.0.0.1", "port": {d}}}],
        \\  "rules": [{{"processes": ["e2e-client*"], "action": "proxy"}}]}}
    , .{proxy_server.address().getPort()});
    var f: Fixture = undefined;
    try f.start(config);
    defer f.stop();
    const far: net.IpAddress = .{ .ip4 = .{ .bytes = .{ 203, 0, 113, 7 }, .port = 80 } };
    try f.roundTrip(far, "x", "far:x");
    var target: [64]u8 = undefined;
    try testing.expectEqualStrings("203.0.113.7:80", proxy.lastTarget(io, &target));
}

test "two connections from the same local port on different addresses are kept apart" {
    const io = testing.io;
    var one: mock.Echo = .{ .banner = "one:" };
    var two: mock.Echo = .{ .banner = "two:" };
    var server_one: mock.Echo.Running = undefined;
    var server_two: mock.Echo.Running = undefined;
    try server_one.start(io, &one);
    defer server_one.stop();
    try server_two.start(io, &two);
    defer server_two.stop();

    var f: Fixture = undefined;
    try f.start(rules_for_client);
    defer f.stop();
    // Both connections are accepted before either is looked up.
    f.gate.want = 2;
    const local_port = sparePort(0);
    const a: net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = local_port } };
    const b: net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 2 }, .port = local_port } };
    var child_a = try f.spawn(server_one.address(), "a", a);
    var child_b = try f.spawn(server_two.address(), "b", b);
    var out_a: [64]u8 = undefined;
    var out_b: [64]u8 = undefined;
    try testing.expectEqualStrings("one:a", try f.finish(&child_a, &out_a));
    try testing.expectEqualStrings("two:b", try f.finish(&child_b, &out_b));
}

test "an intercepted datagram reaches its destination directly, and the answer comes back" {
    var echo: mock.UdpEcho = .{ .banner = "hello " };
    var server: mock.UdpEcho.Running = undefined;
    try server.start(testing.io, &echo);
    defer server.stop();
    var f: Fixture = undefined;
    try f.start(rules_for_client);
    defer f.stop();
    try f.exchange(server.address(), "world", "hello world");
}

test "a blocked application's datagrams go nowhere" {
    var echo: mock.UdpEcho = .{};
    var server: mock.UdpEcho.Running = undefined;
    try server.start(testing.io, &echo);
    defer server.stop();
    var f: Fixture = undefined;
    try f.start(
        \\{"rules": [{"processes": ["e2e-client*"], "localhost": true, "action": "block"}]}
    );
    defer f.stop();
    try f.exchange(server.address(), "world", "");
    try testing.expectEqual(0, echo.received.load(.monotonic));
}

test "an application cannot send to a flow's address itself" {
    if (builtin.os.tag != .linux) return error.SkipZigTest; // flows have addresses on Linux only
    var f: Fixture = undefined;
    try f.start(rules_for_client);
    defer f.stop();
    // Any address there would be carried as the flow it stands for.
    const flow: net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 1, 0, 0 }, .port = f.interceptor.udp.?.address.getPort() } };
    for ([_]bool{ true, false }) |loopback| {
        try f.interceptor.setLoopback(loopback);
        var bufs: [2][64]u8 = undefined;
        const argv = [_][]const u8{ client_path, "udp", f.scope.arg(), ip(&bufs[0], flow), port(&bufs[1], flow), "x" };
        // (The refusal is the error it reports; its trace is noise.)
        var child = try std.process.spawn(f.io, .{ .argv = &argv, .stdin = .ignore, .stdout = .ignore, .stderr = .ignore });
        try testing.expectEqual(std.process.Child.Term{ .exited = 3 }, try child.wait(f.io)); // the send refused
    }
}

test "an intercepted datagram goes through a SOCKS5 UDP association" {
    const io = testing.io;
    var echo: mock.UdpEcho = .{ .banner = "near:" };
    var server: mock.UdpEcho.Running = undefined;
    try server.start(io, &echo);
    defer server.stop();
    var proxy: mock.Proxy = .{ .kind = .socks5 };
    var proxy_server: mock.Proxy.Running = undefined;
    try proxy_server.start(io, &proxy);
    defer proxy_server.stop();

    var buf: [256]u8 = undefined;
    const config = try std.fmt.bufPrint(&buf,
        \\{{"proxies": [{{"id": 1, "type": "socks5", "host": "127.0.0.1", "port": {d}}}],
        \\  "rules": [{{"processes": ["e2e-client*"], "localhost": true, "action": "proxy"}}]}}
    , .{proxy_server.address().getPort()});
    var f: Fixture = undefined;
    try f.start(config);
    defer f.stop();
    try f.exchange(server.address(), "x", "near:x");
    var target: [64]u8 = undefined;
    var expect: [64]u8 = undefined;
    try testing.expectEqualStrings(
        try std.fmt.bufPrint(&expect, "127.0.0.1:{d}", .{server.address().getPort()}),
        proxy.lastTarget(io, &target),
    );
}

test "a datagram to a remote address goes through a SOCKS5 proxy, and the answer arrives as if from there" {
    // Nothing answers at this address (TEST-NET-3): the proxy sends every
    // datagram to the echo server, so only interception can answer.
    const io = testing.io;
    var echo: mock.UdpEcho = .{ .banner = "far:" };
    var server: mock.UdpEcho.Running = undefined;
    try server.start(io, &echo);
    defer server.stop();
    var proxy: mock.Proxy = .{ .kind = .socks5, .upstream = server.address() };
    var proxy_server: mock.Proxy.Running = undefined;
    try proxy_server.start(io, &proxy);
    defer proxy_server.stop();

    var buf: [256]u8 = undefined;
    const config = try std.fmt.bufPrint(&buf,
        \\{{"proxies": [{{"id": 1, "type": "socks5", "host": "127.0.0.1", "port": {d}}}],
        \\  "rules": [{{"processes": ["e2e-client*"], "action": "proxy"}}]}}
    , .{proxy_server.address().getPort()});
    var f: Fixture = undefined;
    try f.start(config);
    defer f.stop();
    const far: net.IpAddress = .{ .ip4 = .{ .bytes = .{ 203, 0, 113, 7 }, .port = 53 } };
    try f.exchange(far, "x", "far:x");
    var target: [64]u8 = undefined;
    try testing.expectEqualStrings("203.0.113.7:53", proxy.lastTarget(io, &target));
}

test "the firewall rule lasts only while interception runs" {
    if (builtin.os.tag != .windows) return error.SkipZigTest; // a Windows Firewall rule
    var f: Fixture = undefined;
    try f.start(rules_for_client);
    var exe_buf: [std.fs.max_path_bytes]u8 = undefined;
    const self = exe_buf[0..try std.process.executablePath(f.io, &exe_buf)];
    const rule = awaitRule(f.io, self, f.listener.port());
    f.stop();
    try testing.expect(!(try rule).exists(testing.io));
}

test "a killed run's firewall rule is swept when the program next starts, and no other rule" {
    if (builtin.os.tag != .windows) return error.SkipZigTest; // a Windows Firewall rule
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const base = sparePort(1); // and the four after it

    // Two runs of the program, with relays of their own; one is killed,
    // the other keeps running.
    var killed: Run = try .idle(io, tmp.dir, base + 1);
    defer killed.child.kill(io);
    var running: Run = try .idle(io, tmp.dir, base + 2);
    defer running.child.kill(io);
    const left = try killed.rule(io);
    const kept = try running.rule(io);
    killed.child.kill(io);
    try testing.expect(left.exists(io));

    // Rules of the user's that look like the leftover: one displayed under
    // its very id, for another program; and one in our group, with an id
    // for the same process and port and the same program, that blocks.
    const id = left.id();
    var name_buf: [64]u8 = undefined;
    const name = try std.fmt.bufPrint(&name_buf, "name={s}", .{id.slice()});
    try testing.expect(netsh(io, .{ "add", "rule", name, "dir=in", "action=block", "protocol=TCP", "localport=1", "program=C:\\Windows\\System32\\notepad.exe" }));
    defer _ = netsh(io, .{ "delete", "rule", name });
    const blocking: firewall.Rule = .{ .pid = left.pid, .port = left.port, .nonce = left.nonce +% 1 };
    var add: firewall.Script = .{};
    var exe_buf: [std.fs.max_path_bytes]u8 = undefined;
    add.print("New-NetFirewallRule -Name '{s}' -DisplayName x -Group '" ++ firewall.group ++ "' -Direction Inbound -Action Block -Protocol TCP -LocalPort {d} -Program '{s}' | Out-Null", .{ blocking.id().slice(), left.port, try Run.exe(io, &exe_buf) });
    try testing.expect(add.run(io));
    defer _ = blocking.remove(io);

    // The next start sweeps before it adds its own rule.
    var next: Run = try .idle(io, tmp.dir, base + 3);
    defer next.child.kill(io);
    const own = try next.rule(io);
    try testing.expect(!left.exists(io));
    try testing.expect(kept.exists(io));
    try testing.expect(blocking.exists(io));
    try testing.expect(netsh(io, .{ "show", "rule", name }));

    // Once both are gone too, the start after that takes both their rules.
    running.child.kill(io);
    next.child.kill(io);
    var last: Run = try .idle(io, tmp.dir, base + 4);
    const found = last.rule(io);
    last.child.kill(io);
    const lasts = try found;
    defer _ = lasts.remove(io);
    try testing.expect(!kept.exists(io));
    try testing.expect(!own.exists(io));
    try testing.expect(blocking.exists(io));
}

test "a crashed run leaves no connection intercepted" {
    const io = testing.io;
    var echo: mock.Echo = .{ .banner = "hello " };
    var server: mock.Echo.Running = undefined;
    try server.start(io, &echo);
    defer server.stop();
    var scope: Scope = undefined;
    try scope.create(io);
    defer scope.destroy(io);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    var run: Run = try .start(io, tmp.dir, sparePort(6), scope.option(),
        \\[{"processes": ["e2e-client*"], "localhost": true, "action": "block"}]
    );
    defer run.child.kill(io);
    try untilAnswer(io, &scope, server.address(), ""); // intercepted, and blocked
    // The rule a crash leaves on Windows is the next start's to sweep (see
    // above); this test takes its own away.
    const left = if (builtin.os.tag == .windows) try run.rule(io) else {};
    defer if (builtin.os.tag == .windows) {
        _ = left.remove(io);
    };
    run.crash(io);
    try untilAnswer(io, &scope, server.address(), "hello world"); // left alone
}

/// Waits up to 10 s for the helper, in `scope`, to be answered `expect`
/// by `dst`. Only a helper that ran to the end counts: one that could not
/// join the scope or connect fails the test, not passes it as blocked.
fn untilAnswer(io: Io, scope: *const Scope, dst: net.IpAddress, expect: []const u8) !void {
    var bufs: [2][64]u8 = undefined;
    const argv = [_][]const u8{ client_path, scope.arg(), ip(&bufs[0], dst), port(&bufs[1], dst), "world" };
    const deadline = Io.Clock.awake.now(io).toMilliseconds() + 10_000;
    while (true) {
        var child = try std.process.spawn(io, .{ .argv = &argv, .stdin = .ignore, .stdout = .pipe, .stderr = .inherit });
        var out: [256]u8 = undefined;
        var reader = child.stdout.?.reader(io, &.{});
        const n = try reader.interface.readSliceShort(&out);
        try testing.expectEqual(std.process.Child.Term{ .exited = 0 }, try child.wait(io));
        if (std.mem.eql(u8, out[0..n], expect)) return;
        if (Io.Clock.awake.now(io).toMilliseconds() > deadline) return testing.expectEqualStrings(expect, out[0..n]);
        try io.sleep(.fromMilliseconds(200), .awake);
    }
}

const firewall = @import("windows/firewall.zig");

/// The program, run with a config of its own.
const Run = struct {
    child: std.process.Child,
    port: u16,

    /// `rules` is the config's rules array.
    fn start(io: Io, dir: Io.Dir, relay_port: u16, scope: []const u8, rules: []const u8) !Run {
        var name_buf: [32]u8 = undefined;
        const name = try std.fmt.bufPrint(&name_buf, "run-{d}.json", .{relay_port});
        var json_buf: [256]u8 = undefined;
        try dir.writeFile(io, .{ .sub_path = name, .data = try std.fmt.bufPrint(&json_buf,
            \\{{"relay": {{"tcp_port": {d}, "udp_port": {d}}}, "rules": {s}}}
        , .{ relay_port, relay_port + 100, rules }) });
        var exe_buf: [std.fs.max_path_bytes]u8 = undefined;
        return .{
            .child = try std.process.spawn(io, .{ .argv = &.{ try exe(io, &exe_buf), "run", name, "--scope", scope }, .cwd = .{ .dir = dir }, .stdin = .ignore, .stdout = .ignore, .stderr = .inherit }),
            .port = relay_port,
        };
    }

    /// For runs that only need their relays and rules: a scope no process
    /// is in, so that they do not relay each other's connections.
    fn idle(io: Io, dir: Io.Dir, relay_port: u16) !Run {
        return start(io, dir, relay_port, "nothing-runs-as-this.exe", "[]");
    }

    /// Ends the run as a crash would, with no chance to clean up.
    fn crash(r: *Run, io: Io) void {
        if (builtin.os.tag == .windows) return r.child.kill(io); // TerminateProcess
        _ = linux.kill(r.child.id.?, .KILL);
        _ = r.child.wait(io) catch {};
    }

    /// The program, by a path that holds from any directory: on Windows
    /// the copy beside this test, which has WinDivert beside it.
    fn exe(io: Io, buf: *[std.fs.max_path_bytes]u8) ![]const u8 {
        if (builtin.os.tag != .windows) return buf[0..try Io.Dir.cwd().realPathFile(io, options.program, buf)];
        var self_buf: [std.fs.max_path_bytes]u8 = undefined;
        const self = self_buf[0..try std.process.executablePath(io, &self_buf)];
        return std.fmt.bufPrint(buf, "{s}\\zigproxy.exe", .{std.fs.path.dirname(self).?});
    }

    fn rule(r: *const Run, io: Io) !firewall.Rule {
        var exe_buf: [std.fs.max_path_bytes]u8 = undefined;
        return awaitRule(io, try exe(io, &exe_buf), r.port);
    }
};

/// Waits up to 30 s for `program`'s rule for `relay_port`: rules are listed and
/// added through PowerShell, which is slow to start.
fn awaitRule(io: Io, program: []const u8, relay_port: u16) !firewall.Rule {
    const deadline = Io.Clock.awake.now(io).toMilliseconds() + 30_000;
    while (Io.Clock.awake.now(io).toMilliseconds() < deadline) {
        const found = try firewall.list(testing.allocator, io, program);
        defer testing.allocator.free(found);
        for (found) |f| if (f.ours and f.rule.port == relay_port) return f.rule;
        try io.sleep(.fromMilliseconds(200), .awake);
    }
    return error.NoFirewallRule;
}

fn netsh(io: Io, args: anytype) bool {
    const argv: [3 + args.len][]const u8 = .{ "netsh.exe", "advfirewall", "firewall" } ++ args;
    var child = std.process.spawn(io, .{ .argv = &argv, .stdin = .ignore, .stdout = .ignore, .stderr = .ignore, .create_no_window = true }) catch return false;
    const term = child.wait(io) catch return false;
    return term == .exited and term.exited == 0;
}
