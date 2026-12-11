//! Benchmarks: how much zigproxy costs an application's traffic.
//!
//! The same workloads run four ways, against servers on loopback in this
//! process:
//!
//!   direct          the application talks to the server, nothing between
//!   SOCKS5 in app   the application itself uses a SOCKS5 proxy
//!   zigproxy direct zigproxy intercepts it, and a rule sends it direct
//!   zigproxy SOCKS5 zigproxy intercepts it and sends it through that proxy
//!
//! "zigproxy direct" against "direct" is the cost of interception and the
//! relay alone; "zigproxy SOCKS5" against "SOCKS5 in app" is the cost of
//! zigproxy in front of the same proxy. The application is a separate
//! process (zigproxy-bench-client), so that only it is intercepted; the real
//! program runs with a config of its own, and its CPU time and memory are
//! read from the system while the workloads run.
//!
//!   zig build bench -Doptimize=ReleaseSafe [-Dbench-quick] [-Dbench-reps=N]
//!
//! Needs root (Linux) or administrator (Windows, with -Dwindivert). Prints
//! a Markdown report on stdout and progress on stderr.

const builtin = @import("builtin");
const std = @import("std");
const Io = std.Io;
const net = Io.net;
const linux = std.os.linux;
const mock = @import("mock");
const options = @import("bench");
const client = @import("client.zig");

const config_name = "zigproxy-bench.json";
const relay_port = 24510;
/// zigproxy's control interface, for its timing (see src/engine/timing.zig).
const control_port = 24511;
const control_token = "0123456789abcdef0123456789abcdef";
const token_name = "zigproxy-bench.token";
const client_name = "zigproxy-bench-client";

const Scenario = struct {
    name: []const u8,
    /// What zigproxy's rule does; null: zigproxy is not running.
    rule: ?enum { direct, socks } = null,
    /// The application uses the SOCKS5 proxy itself.
    socks_in_app: bool = false,
};

const scenarios = [_]Scenario{
    .{ .name = "direct" },
    .{ .name = "SOCKS5 in app", .socks_in_app = true },
    .{ .name = "zigproxy direct", .rule = .direct },
    .{ .name = "zigproxy SOCKS5", .rule = .socks },
};

const Target = enum { bulk, echo, once, udp_echo, udp_sink };

const Step = struct {
    workload: []const u8,
    target: Target,
    count: u64,
    quick: u64,
    streams: u32 = 1,
    /// Only measured with zigproxy running (it measures zigproxy).
    zigproxy_only: bool = false,
    /// The application's own SOCKS5 support here is TCP only.
    udp: bool = false,
    once: bool = false,
};

const GiB = 1 << 30;
const MiB = 1 << 20;

const steps = [_]Step{
    .{ .workload = "upload", .target = .bulk, .count = GiB, .quick = 256 * MiB },
    .{ .workload = "download", .target = .bulk, .count = GiB, .quick = 256 * MiB },
    .{ .workload = "upload", .target = .bulk, .count = GiB, .quick = 256 * MiB, .streams = 8 },
    .{ .workload = "connect", .target = .once, .count = 2000, .quick = 300 },
    .{ .workload = "rr", .target = .echo, .count = 20000, .quick = 3000 },
    .{ .workload = "udp-rr", .target = .udp_echo, .count = 20000, .quick = 3000, .udp = true },
    .{ .workload = "udp-flood", .target = .udp_sink, .count = 200000, .quick = 40000, .udp = true },
    .{ .workload = "hold", .target = .echo, .count = 1000, .quick = 200, .zigproxy_only = true, .once = true },
};

/// One run of a workload: the client's results, and what zigproxy spent.
const Sample = struct {
    // From the client.
    ns: u64 = 0,
    bytes: u64 = 0,
    n: u64 = 0,
    p50: u64 = 0,
    p90: u64 = 0,
    p99: u64 = 0,
    max: u64 = 0,
    lost: u64 = 0,
    sent: u64 = 0,
    held: u64 = 0,
    // Measured here.
    count: u64 = 0,
    delivered_bytes: u64 = 0,
    delivered: u64 = 0,
    cpu_ns: u64 = 0,
    rss_before: u64 = 0,
    rss_held: u64 = 0,
    threads_before: u64 = 0,
    threads_held: u64 = 0,
    /// What zigproxy's own timing says about this run.
    timing: ?Timing = null,
};

/// The stages zigproxy times, in the order it reports them.
const timing_stages = [_]struct { name: []const u8, label: []const u8 }{
    .{ .name = "relay_start", .label = "Accepted until its task starts" },
    .{ .name = "relay_lookup", .label = "Finding where it was going" },
    .{ .name = "relay_dial", .label = "Connecting onward, with the timer" },
    .{ .name = "dial_connect", .label = "Connecting onward alone" },
    .{ .name = "divert_lock", .label = "Waiting for the packet loop's lock (Windows)" },
    .{ .name = "divert_syn", .label = "Handling a packet that opens a connection (Windows)" },
    .{ .name = "divert_other", .label = "Handling any other TCP packet (Windows)" },
    .{ .name = "owner_table", .label = "Reading the TCP table (Windows)" },
    .{ .name = "owner_exe", .label = "Reading the program's path (Windows)" },
    .{ .name = "owner_event", .label = "Finding the owner from connect() reports (Windows)" },
    .{ .name = "owner_wait", .label = "Waiting for a late connect() report (Windows)" },
};

/// Must match src/engine/timing.zig: bucket 0 is under 1 µs, bucket k
/// under 2^k µs.
const timing_buckets = 25;

const StageStat = struct {
    count: u64 = 0,
    sum_ns: u64 = 0,
    max_ns: u64 = 0,
    histogram: [timing_buckets]u64 = @splat(0),

    fn add(a: *StageStat, b: StageStat) void {
        a.count += b.count;
        a.sum_ns += b.sum_ns;
        a.max_ns = @max(a.max_ns, b.max_ns);
        for (&a.histogram, b.histogram) |*x, y| x.* += y;
    }

    /// The upper bound, in µs, of the bucket holding the `pct`th percentile.
    fn quantileUs(a: *const StageStat, pct: u64) u64 {
        if (a.count == 0) return 0;
        const want = (a.count * pct + 99) / 100;
        var seen: u64 = 0;
        for (a.histogram, 0..) |n, k| {
            seen += n;
            if (seen >= want) return @as(u64, 1) << @intCast(k);
        }
        return @as(u64, 1) << timing_buckets;
    }
};

const Events = struct {
    syn_again: u64 = 0,
    relay_untracked: u64 = 0,
    rst_app: u64 = 0,
    rst_relay: u64 = 0,
};

const Timing = struct {
    peak: u64 = 0,
    dropped: u64 = 0,
    events: Events = .{},
    stages: [timing_stages.len]StageStat = @splat(.{}),
};

const max_reps = 9;

const Cell = struct {
    /// Every run in order; null where the run failed.
    runs: [max_reps]?Sample = undefined,
    len: usize = 0,

    fn failures(c: *const Cell) usize {
        var k: usize = 0;
        for (c.runs[0..c.len]) |r| k += @intFromBool(r == null);
        return k;
    }

    /// The median over the runs that worked of `f(sample)`, or null if
    /// none did.
    fn median(c: *const Cell, f: *const fn (Sample) ?f64) ?f64 {
        var v: [max_reps]f64 = undefined;
        var k: usize = 0;
        for (c.runs[0..c.len]) |r| if (r) |s| if (f(s)) |x| {
            v[k] = x;
            k += 1;
        };
        if (k == 0) return null;
        std.mem.sort(f64, v[0..k], {}, std.sort.asc(f64));
        return if (k % 2 == 1) v[k / 2] else (v[k / 2 - 1] + v[k / 2]) / 2;
    }
};

const Memory = struct { idle_rss: u64 = 0, peak_rss: u64 = 0 };

pub fn main(init: std.process.Init) !u8 {
    // As zigproxy does on Windows (see src/app/main.zig): the mock servers
    // take a thread or two per connection, and the default 16 MiB committed
    // for each would meet the system's commit limit in the held connections
    // test, for this process and then for zigproxy.
    var threaded: Io.Threaded = if (builtin.os.tag == .windows) .init(init.gpa, .{
        .stack_size = 256 * 1024,
        .argv0 = .init(init.minimal.args),
        .environ = init.minimal.environ,
    }) else undefined;
    _ = &threaded;
    defer if (builtin.os.tag == .windows) threaded.deinit();
    const io = if (builtin.os.tag == .windows) threaded.io() else init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    var quick = false;
    var reps: usize = 3;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--quick")) {
            quick = true;
        } else if (std.mem.eql(u8, args[i], "--reps") and i + 1 < args.len) {
            i += 1;
            reps = std.math.clamp(try std.fmt.parseInt(usize, args[i], 10), 1, max_reps);
        } else {
            std.debug.print("usage: zigproxy-bench [--quick] [--reps N]\n", .{});
            return 2;
        }
    }
    if (builtin.os.tag == .linux and linux.geteuid() != 0) {
        std.debug.print("zigproxy-bench: interception needs root\n", .{});
        return 2;
    }

    var scope: Scope = undefined;
    try scope.create(io);
    defer scope.destroy(io);

    // The servers, on loopback.
    var bulk: Bulk = .{};
    var bulk_server: Bulk.Running = undefined;
    try bulk_server.start(io, &bulk);
    defer bulk_server.stop();
    var echo: mock.Echo = .{};
    var echo_server: mock.Echo.Running = undefined;
    try echo_server.start(io, &echo);
    defer echo_server.stop();
    var once: Once = .{};
    var once_server: Once.Running = undefined;
    try once_server.start(io, &once);
    defer once_server.stop();
    // Answers until zigproxy blocks it: then zigproxy is intercepting.
    var probe: mock.Echo = .{ .banner = "ok" };
    var probe_server: mock.Echo.Running = undefined;
    try probe_server.start(io, &probe);
    defer probe_server.stop();
    var udp_echo: mock.UdpEcho = .{};
    var udp_echo_server: mock.UdpEcho.Running = undefined;
    try udp_echo_server.start(io, &udp_echo);
    defer udp_echo_server.stop();
    var sink: UdpSink = undefined;
    try sink.start(io);
    defer sink.stop();
    var socks: mock.Proxy = .{ .kind = .socks5 };
    var socks_server: mock.Proxy.Running = undefined;
    try socks_server.start(io, &socks);
    defer socks_server.stop();
    const socks_port = socks_server.address().getPort();

    var cells: [scenarios.len][steps.len]Cell = @splat(@splat(.{}));
    var memory: [scenarios.len]Memory = @splat(.{});

    const at: Addresses = .{
        .bulk = bulk_server.address(),
        .echo = echo_server.address(),
        .once = once_server.address(),
        .udp_echo = udp_echo_server.address(),
        .udp_sink = sink.address(),
        .socks_port = socks_port,
    };

    // Round by round, every setup in each round, so that a slow patch on a
    // shared machine lands on all four rather than on one.
    for (0..reps) |round| {
        for (scenarios, 0..) |sc, si| {
            std.debug.print("== round {d} of {d}: {s}\n", .{ round + 1, reps, sc.name });
            var running: ?Running = null;
            if (sc.rule) |rule| {
                var json_buf: [512]u8 = undefined;
                const json = try std.fmt.bufPrint(&json_buf,
                    \\{{"proxies": [{{"id": 1, "name": "socks", "type": "socks5", "host": "127.0.0.1", "port": {d}}}],
                    \\  "rules": [
                    \\    {{"processes": ["{s}*"], "ports": ["{d}"], "localhost": true, "action": "block"}},
                    \\    {{"processes": ["{s}*"], "localhost": true, "action": "{s}"}}
                    \\  ],
                    \\  "relay": {{"tcp_port": {d}}}}}
                , .{ socks_port, client_name, probe_server.address().getPort(), client_name, if (rule == .direct) "direct" else "proxy", relay_port });
                running = Running.start(io, &scope, json, probe_server.address()) catch |err| {
                    std.debug.print("zigproxy did not start intercepting: {t}\n", .{err});
                    return 1;
                };
                if (round == 0) memory[si].idle_rss = running.?.usage(io).rss;
            }
            defer if (running) |*r| r.stop(io);

            // One smaller, uncounted run of each test first.
            if (round == 0) {
                for (steps) |step| {
                    if (step.once or skip(sc, step)) continue;
                    _ = measure(io, if (running) |*r| r else null, &scope, sc, step, true, at, &sink) catch |err| {
                        std.debug.print("  warm-up {s} x{d}: failed: {t}\n", .{ step.workload, step.streams, err });
                        continue;
                    };
                }
            }

            for (steps, 0..) |step, ti| {
                if (skip(sc, step) or (step.once and round > 0)) continue;
                const cell = &cells[si][ti];
                const s: ?Sample = measure(io, if (running) |*r| r else null, &scope, sc, step, quick, at, &sink) catch |err| blk: {
                    std.debug.print("  {s} x{d}: failed: {t}\n", .{ step.workload, step.streams, err });
                    break :blk null;
                };
                cell.runs[cell.len] = s;
                cell.len += 1;
                if (s) |v| std.debug.print("  {s} x{d}: {d} ms\n", .{ step.workload, step.streams, v.ns / std.time.ns_per_ms });
            }
            if (running) |*r| memory[si].peak_rss = @max(memory[si].peak_rss, r.usage(io).peak_rss);
        }
    }

    var out_buf: [4096]u8 = undefined;
    var out = Io.File.stdout().writer(io, &out_buf);
    try report(&out.interface, &cells, &memory, quick, reps);
    try out.interface.flush();
    return 0;
}

/// Whether a test does not apply to a setup.
fn skip(sc: Scenario, step: Step) bool {
    return (step.zigproxy_only and sc.rule == null) or (step.udp and sc.socks_in_app);
}

const Addresses = struct {
    bulk: net.IpAddress,
    echo: net.IpAddress,
    once: net.IpAddress,
    udp_echo: net.IpAddress,
    udp_sink: net.IpAddress,
    socks_port: u16,
};

fn measure(io: Io, running: ?*Running, scope: *const Scope, sc: Scenario, step: Step, quick: bool, at: Addresses, sink: *UdpSink) !Sample {
    const dst = switch (step.target) {
        .bulk => at.bulk,
        .echo => at.echo,
        .once => at.once,
        .udp_echo => at.udp_echo,
        .udp_sink => at.udp_sink,
    };
    const count = if (quick) step.quick else step.count;
    var bufs: [5][24]u8 = undefined;
    const argv = [_][]const u8{
        options.client,
        if (running != null) scope.arg() else "-",
        step.workload,
        ip(&bufs[0], dst),
        try std.fmt.bufPrint(&bufs[1], "{d}", .{dst.getPort()}),
        try std.fmt.bufPrint(&bufs[2], "{d}", .{count}),
        try std.fmt.bufPrint(&bufs[3], "{d}", .{step.streams}),
        if (sc.socks_in_app) try std.fmt.bufPrint(&bufs[4], "{d}", .{at.socks_port}) else "0",
    };

    const before: Usage = if (running) |r| r.usage(io) else .{};
    if (running) |r| r.resetTiming(io);
    sink.reset();
    var s: Sample = .{ .count = count, .rss_before = before.rss, .threads_before = before.threads };
    const hold = std.mem.eql(u8, step.workload, "hold");
    var child = try std.process.spawn(io, .{ .argv = &argv, .stdin = if (hold) .pipe else .ignore, .stdout = .pipe, .stderr = .inherit });
    errdefer child.kill(io);
    var reader = child.stdout.?.reader(io, &.{});
    if (hold) {
        var held: [5]u8 = undefined;
        _ = try reader.interface.readSliceShort(&held);
        if (running) |r| {
            const u = r.usage(io);
            s.rss_held = u.rss;
            s.threads_held = u.threads;
        }
        child.stdin.?.close(io);
        child.stdin = null;
    }
    var line: [512]u8 = undefined;
    const len = try reader.interface.readSliceShort(&line);
    const ok = switch (try child.wait(io)) {
        .exited => |code| code == 0,
        else => false,
    };
    if (!ok) {
        // What zigproxy saw meanwhile, to set beside the client's account.
        if (running) |r| if (r.readTiming(io)) |t| {
            const e = t.events;
            std.debug.print("  zigproxy saw: {d} SYNs again on open connections, {d} relay packets for no connection, " ++
                "{d} resets from applications, {d} from the relay; at most {d} relay connections open, {d} dropped\n", .{ e.syn_again, e.relay_untracked, e.rst_app, e.rst_relay, t.peak, t.dropped });
        };
        return error.ClientFailed;
    }
    try parse(&s, line[0..len]);
    if (running) |r| {
        s.cpu_ns = r.usage(io).cpu_ns -| before.cpu_ns;
        s.timing = r.readTiming(io);
    }
    if (step.target == .udp_sink) {
        // Let the last datagrams land.
        try io.sleep(.fromMilliseconds(300), .awake);
        s.delivered = sink.datagrams.load(.monotonic);
        s.delivered_bytes = sink.bytes.load(.monotonic);
    }
    return s;
}

const control_port_text = std.fmt.comptimePrint("{d}", .{control_port});

fn parseTiming(body: []const u8) !Timing {
    var mem: [64 * 1024]u8 = undefined;
    var fba: std.heap.FixedBufferAllocator = .init(&mem);
    const Json = struct {
        peak: u64,
        dropped: u64,
        stages: []const struct { name: []const u8, count: u64, sum_ns: u64, max_ns: u64, histogram: []const u64 },
        events: Events = .{},
    };
    const parsed = try std.json.parseFromSlice(Json, fba.allocator(), body, .{ .ignore_unknown_fields = true });
    var t: Timing = .{ .peak = parsed.value.peak, .dropped = parsed.value.dropped, .events = parsed.value.events };
    for (parsed.value.stages) |stage| for (timing_stages, 0..) |known, i| {
        if (!std.mem.eql(u8, stage.name, known.name)) continue;
        var st: StageStat = .{ .count = stage.count, .sum_ns = stage.sum_ns, .max_ns = stage.max_ns };
        for (stage.histogram[0..@min(stage.histogram.len, timing_buckets)], 0..) |n, k| st.histogram[k] = n;
        t.stages[i] = st;
    };
    return t;
}

fn parse(s: *Sample, line: []const u8) !void {
    var it = std.mem.tokenizeAny(u8, line, " \r\n");
    while (it.next()) |pair| {
        const eq = std.mem.indexOfScalar(u8, pair, '=') orelse return error.BadClientOutput;
        const key = pair[0..eq];
        const value = try std.fmt.parseInt(u64, pair[eq + 1 ..], 10);
        inline for (.{ "ns", "bytes", "n", "p50", "p90", "p99", "max", "lost", "sent", "held" }) |name| {
            if (std.mem.eql(u8, key, name)) @field(s, name) = value;
        }
    }
}

fn ip(buf: []u8, a: net.IpAddress) []const u8 {
    const b = a.ip4.bytes;
    return std.fmt.bufPrint(buf, "{d}.{d}.{d}.{d}", .{ b[0], b[1], b[2], b[3] }) catch unreachable;
}

// ----------------------------------------------------------------- report ---

const Metric = struct {
    label: []const u8,
    step: usize,
    f: *const fn (Sample) ?f64,
    /// Digits after the point.
    precision: u8 = 0,
};

fn mibPerS(s: Sample) ?f64 {
    if (s.ns == 0) return null;
    return @as(f64, @floatFromInt(s.bytes)) / MiB / seconds(s.ns);
}
fn perSecond(s: Sample) ?f64 {
    if (s.ns == 0) return null;
    return @as(f64, @floatFromInt(s.count)) / seconds(s.ns);
}
fn p50us(s: Sample) ?f64 {
    return if (s.n == 0) null else micro(s.p50);
}
fn p99us(s: Sample) ?f64 {
    return if (s.n == 0) null else micro(s.p99);
}
fn lossPct(s: Sample) ?f64 {
    if (s.sent > 0) return 100 * (1 - @as(f64, @floatFromInt(s.delivered)) / @as(f64, @floatFromInt(s.sent)));
    if (s.count > 0 and s.n + s.lost > 0) return 100 * @as(f64, @floatFromInt(s.lost)) / @as(f64, @floatFromInt(s.count));
    return null;
}
fn deliveredMibPerS(s: Sample) ?f64 {
    if (s.ns == 0) return null;
    return @as(f64, @floatFromInt(s.delivered_bytes)) / MiB / seconds(s.ns);
}
fn cpuMsPerGib(s: Sample) ?f64 {
    if (s.cpu_ns == 0 and s.bytes == 0) return null;
    return @as(f64, @floatFromInt(s.cpu_ns)) / std.time.ns_per_ms / (@as(f64, @floatFromInt(s.bytes)) / GiB);
}
fn cpuMsPer1000(s: Sample) ?f64 {
    if (s.count == 0) return null;
    return @as(f64, @floatFromInt(s.cpu_ns)) / std.time.ns_per_ms / (@as(f64, @floatFromInt(s.count)) / 1000);
}
fn cpuMsPerGibDelivered(s: Sample) ?f64 {
    if (s.delivered_bytes == 0) return null;
    return @as(f64, @floatFromInt(s.cpu_ns)) / std.time.ns_per_ms / (@as(f64, @floatFromInt(s.delivered_bytes)) / GiB);
}
fn heldCount(s: Sample) ?f64 {
    return @as(f64, @floatFromInt(s.held));
}
fn kibPerHeld(s: Sample) ?f64 {
    if (s.held == 0 or s.rss_held == 0) return null;
    return (@as(f64, @floatFromInt(s.rss_held)) - @as(f64, @floatFromInt(s.rss_before))) / 1024 / @as(f64, @floatFromInt(s.held));
}
fn threadsPerHeld(s: Sample) ?f64 {
    if (s.held == 0 or s.threads_held == 0) return null;
    return (@as(f64, @floatFromInt(s.threads_held)) - @as(f64, @floatFromInt(s.threads_before))) / @as(f64, @floatFromInt(s.held));
}

fn seconds(ns: u64) f64 {
    return @as(f64, @floatFromInt(ns)) / std.time.ns_per_s;
}
fn micro(ns: u64) f64 {
    return @as(f64, @floatFromInt(ns)) / std.time.ns_per_us;
}

const traffic = [_]Metric{
    .{ .label = "TCP upload, 1 connection (MiB/s)", .step = 0, .f = mibPerS },
    .{ .label = "TCP download, 1 connection (MiB/s)", .step = 1, .f = mibPerS },
    .{ .label = "TCP upload, 8 connections (MiB/s)", .step = 2, .f = mibPerS },
    .{ .label = "New connections, one at a time (per s)", .step = 3, .f = perSecond },
    .{ .label = "Connect + first byte back, p50 (µs)", .step = 3, .f = p50us, .precision = 1 },
    .{ .label = "Connect + first byte back, p99 (µs)", .step = 3, .f = p99us, .precision = 1 },
    .{ .label = "Round trip on an open connection, p50 (µs)", .step = 4, .f = p50us, .precision = 1 },
    .{ .label = "Round trip on an open connection, p99 (µs)", .step = 4, .f = p99us, .precision = 1 },
    .{ .label = "UDP round trip, p50 (µs)", .step = 5, .f = p50us, .precision = 1 },
    .{ .label = "UDP round trip, p99 (µs)", .step = 5, .f = p99us, .precision = 1 },
    .{ .label = "UDP round trips lost (%)", .step = 5, .f = lossPct, .precision = 2 },
    .{ .label = "UDP flood delivered (MiB/s)", .step = 6, .f = deliveredMibPerS },
    .{ .label = "UDP flood lost (%)", .step = 6, .f = lossPct, .precision = 1 },
};

const cost = [_]Metric{
    .{ .label = "CPU per GiB, upload, 1 connection (ms)", .step = 0, .f = cpuMsPerGib },
    .{ .label = "CPU per GiB, download, 1 connection (ms)", .step = 1, .f = cpuMsPerGib },
    .{ .label = "CPU per GiB, upload, 8 connections (ms)", .step = 2, .f = cpuMsPerGib },
    .{ .label = "CPU per 1000 connections (ms)", .step = 3, .f = cpuMsPer1000 },
    .{ .label = "CPU per 1000 UDP round trips (ms)", .step = 5, .f = cpuMsPer1000, .precision = 1 },
    .{ .label = "CPU per GiB of UDP delivered (ms)", .step = 6, .f = cpuMsPerGibDelivered },
    .{ .label = "Connections held open at once (of the ones tried)", .step = 7, .f = heldCount },
    .{ .label = "Memory per held connection (KiB)", .step = 7, .f = kibPerHeld, .precision = 1 },
    .{ .label = "Threads per held connection", .step = 7, .f = threadsPerHeld, .precision = 2 },
};

fn report(w: *Io.Writer, cells: *const [scenarios.len][steps.len]Cell, memory: *const [scenarios.len]Memory, quick: bool, reps: usize) !void {
    try w.print("### zigproxy benchmark: {t} {t}, {d} CPUs{s}\n\n", .{ builtin.cpu.arch, builtin.os.tag, std.Thread.getCpuCount() catch 0, if (quick) ", quick run" else "" });
    try w.print("Loopback, median of {d} runs ({d} for held connections); the setups take turns round by round, " ++
        "after one smaller warm-up run of each test. " ++
        "Sizes: {s}.\n\n", .{ reps, 1, if (quick) "256 MiB per transfer, 300 connections, 3000 round trips" else "1 GiB per transfer, 2000 connections, 20000 round trips" });
    try w.writeAll("| | direct | SOCKS5 in app | zigproxy direct | zigproxy SOCKS5 |\n|---|---:|---:|---:|---:|\n");
    for (traffic) |m| try row(w, cells, m, &.{ 0, 1, 2, 3 });
    try w.writeAll("\nzigproxy's own cost (the program's CPU time and memory, read from the system):\n\n");
    try w.writeAll("| | zigproxy direct | zigproxy SOCKS5 |\n|---|---:|---:|\n");
    for (cost) |m| try row(w, cells, m, &.{ 2, 3 });
    try w.writeAll("| Memory when idle (MiB) |");
    for ([_]usize{ 2, 3 }) |si| try w.print(" {d:.1} |", .{@as(f64, @floatFromInt(memory[si].idle_rss)) / MiB});
    try w.writeAll("\n| Peak memory over the run (MiB) |");
    for ([_]usize{ 2, 3 }) |si| try w.print(" {d:.1} |", .{@as(f64, @floatFromInt(memory[si].peak_rss)) / MiB});
    try timingReport(w, cells);
    try w.writeAll("\n\n<details><summary>Every run, in order</summary>\n\n");
    try w.writeAll("| | direct | SOCKS5 in app | zigproxy direct | zigproxy SOCKS5 |\n|---|---|---|---|---|\n");
    for (traffic) |m| try runs(w, cells, m);
    try w.writeAll("\n</details>\n");
}

/// Where zigproxy's time goes in the connections test, from its own timing,
/// all runs added together.
fn timingReport(w: *Io.Writer, cells: *const [scenarios.len][steps.len]Cell) !void {
    const connect_step = 3;
    const hold_step = 7;
    var total: [2][timing_stages.len]StageStat = @splat(@splat(.{}));
    var connections: [2]u64 = @splat(0);
    var any = false;
    for ([_]usize{ 2, 3 }, 0..) |si, col| {
        const cell = &cells[si][connect_step];
        for (cell.runs[0..cell.len]) |r| if (r) |s| if (s.timing) |t| {
            any = true;
            connections[col] += s.count;
            for (&total[col], t.stages) |*a, b| a.add(b);
        };
    }
    if (!any) return;
    try w.writeAll("\n\nWhere zigproxy's time goes in the connections test, from its own timing " ++
        "(all runs together; p50 and p99 are the upper bounds of power-of-two buckets):\n\n");
    try w.writeAll("| Stage | direct: per connection | mean (µs) | p50 ≤ (µs) | p99 ≤ (µs) | max (µs) " ++
        "| SOCKS5: per connection | mean (µs) | p50 ≤ (µs) | p99 ≤ (µs) | max (µs) |\n" ++
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n");
    for (timing_stages, 0..) |stage, i| {
        if (total[0][i].count == 0 and total[1][i].count == 0) continue;
        try w.print("| {s} |", .{stage.label});
        for (0..2) |col| {
            const st = &total[col][i];
            if (st.count == 0) {
                try w.writeAll(" — | — | — | — | — |");
                continue;
            }
            const per: f64 = if (connections[col] == 0) 0 else @as(f64, @floatFromInt(st.count)) / @as(f64, @floatFromInt(connections[col]));
            const mean = @as(f64, @floatFromInt(st.sum_ns)) / @as(f64, @floatFromInt(st.count)) / std.time.ns_per_us;
            try w.print(" {d:.2} | {d:.1} | {d} | {d} | {d} |", .{ per, mean, st.quantileUs(50), st.quantileUs(99), st.max_ns / std.time.ns_per_us });
        }
        try w.writeAll("\n");
    }
    try w.writeAll("\nIn the held connections test, zigproxy's relay had at most");
    for ([_]usize{ 2, 3 }, 0..) |si, col| {
        const cell = &cells[si][hold_step];
        var peak: u64 = 0;
        var dropped: u64 = 0;
        var seen = false;
        for (cell.runs[0..cell.len]) |r| if (r) |s| if (s.timing) |t| {
            seen = true;
            peak = @max(peak, t.peak);
            dropped += t.dropped;
        };
        try w.writeAll(if (col == 0) " " else "; ");
        if (seen) {
            try w.print("{d} connections open and dropped {d} for being too busy ({s})", .{ peak, dropped, scenarios[si].name });
        } else try w.print("no reading ({s})", .{scenarios[si].name});
    }
    try w.writeAll(".\n");
}

fn runs(w: *Io.Writer, cells: *const [scenarios.len][steps.len]Cell, m: Metric) !void {
    try w.print("| {s} |", .{m.label});
    for (0..scenarios.len) |si| {
        const cell = &cells[si][m.step];
        if (cell.len == 0) {
            try w.writeAll(" — |");
            continue;
        }
        for (cell.runs[0..cell.len], 0..) |r, k| {
            try w.writeAll(if (k == 0) " " else ", ");
            const v = if (r) |sample| m.f(sample) else null;
            if (r == null) {
                try w.writeAll("failed");
            } else if (v) |x| switch (m.precision) {
                0 => try w.print("{d:.0}", .{x}),
                1 => try w.print("{d:.1}", .{x}),
                else => try w.print("{d:.2}", .{x}),
            } else try w.writeAll("—");
        }
        try w.writeAll(" |");
    }
    try w.writeAll("\n");
}

fn row(w: *Io.Writer, cells: *const [scenarios.len][steps.len]Cell, m: Metric, columns: []const usize) !void {
    try w.print("| {s} |", .{m.label});
    for (columns) |si| {
        const cell = &cells[si][m.step];
        if (cell.median(m.f)) |v| {
            switch (m.precision) {
                0 => try w.print(" {d:.0}", .{v}),
                1 => try w.print(" {d:.1}", .{v}),
                else => try w.print(" {d:.2}", .{v}),
            }
            const failed = cell.failures();
            if (failed > 0) try w.print(" ({d} of {d} runs failed)", .{ failed, cell.len });
            try w.writeAll(" |");
        } else try w.writeAll(if (cell.len > 0 and cell.failures() == cell.len) " all runs failed |" else " — |");
    }
    try w.writeAll("\n");
}

// ---------------------------------------------------------------- servers ---

/// Takes an upload and answers one byte once it has all arrived, or sends
/// a download and closes (see client.Op).
const Bulk = struct {
    const Running = mock.Server(Bulk, handle);

    fn handle(_: *Bulk, io: Io, conn: net.Stream) void {
        var buf: [64 * 1024]u8 = undefined;
        var head: [client.header_len]u8 = undefined;
        var got: usize = 0;
        while (got < head.len) {
            const n = readSome(io, conn, head[got..]);
            if (n == 0) return;
            got += n;
        }
        const bytes = std.mem.readInt(u64, head[1..9], .big);
        var w = conn.writer(io, &.{});
        switch (head[0]) {
            @backingInt(client.Op.upload) => {
                var left = bytes;
                while (left > 0) {
                    const n = readSome(io, conn, buf[0..@intCast(@min(left, buf.len))]);
                    if (n == 0) return;
                    left -= n;
                }
                w.interface.writeAll("k") catch return;
            },
            @backingInt(client.Op.download) => {
                @memset(&buf, 0x96);
                var left = bytes;
                while (left > 0) {
                    const k: usize = @intCast(@min(left, buf.len));
                    w.interface.writeAll(buf[0..k]) catch return;
                    left -= k;
                }
            },
            else => {},
        }
    }

    fn readSome(io: Io, conn: net.Stream, buf: []u8) usize {
        var data: [1][]u8 = .{buf};
        return conn.read(io, &data) catch 0;
    }
};

/// Echoes one byte and closes. The server closing first leaves the
/// closed connection's wait (TIME_WAIT) on its side, not on a client port:
/// thousands of connections in a row would otherwise run Windows out of
/// ephemeral ports, which it holds for minutes.
const Once = struct {
    const Running = mock.Server(Once, handle);

    fn handle(_: *Once, io: Io, conn: net.Stream) void {
        var b: [1]u8 = undefined;
        if (Bulk.readSome(io, conn, &b) != 1) return;
        var w = conn.writer(io, &.{});
        w.interface.writeAll(&b) catch {};
    }
};

/// Counts the datagrams that reach it.
const UdpSink = struct {
    io: Io,
    socket: net.Socket,
    future: Io.Future(Io.Cancelable!void),
    datagrams: std.atomic.Value(u64) = .init(0),
    bytes: std.atomic.Value(u64) = .init(0),

    fn start(s: *UdpSink, io: Io) !void {
        const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
        s.* = .{ .io = io, .socket = try addr.bind(io, .{ .mode = .dgram }), .future = undefined };
        s.future = try io.concurrent(loop, .{s});
    }

    fn address(s: *const UdpSink) net.IpAddress {
        return s.socket.address;
    }

    fn reset(s: *UdpSink) void {
        s.datagrams.store(0, .monotonic);
        s.bytes.store(0, .monotonic);
    }

    fn stop(s: *UdpSink) void {
        s.future.cancel(s.io) catch {};
        s.socket.close(s.io);
    }

    fn loop(s: *UdpSink) Io.Cancelable!void {
        var buf: [2048]u8 = undefined;
        while (true) {
            const msg = s.socket.receive(s.io, &buf) catch |err| switch (err) {
                error.Canceled => |c| return c,
                else => continue,
            };
            _ = s.datagrams.fetchAdd(1, .monotonic);
            _ = s.bytes.fetchAdd(msg.data.len, .monotonic);
        }
    }
};

// --------------------------------------------------------------- zigproxy ---

/// The processes zigproxy intercepts: only the benchmark's client.
const Scope = switch (builtin.os.tag) {
    .linux => struct {
        buf: [std.fs.max_path_bytes]u8,
        path: []const u8,

        fn create(s: *Scope, io: Io) !void {
            var mounts_buf: [16 * 1024]u8 = undefined;
            const root = try cgroup2Root(io, &mounts_buf);
            s.path = try std.fmt.bufPrint(&s.buf, "{s}/zigproxy-bench-{d}", .{ root, linux.getpid() });
            Io.Dir.cwd().createDir(io, s.path, .default_dir) catch |err| switch (err) {
                error.PathAlreadyExists => {},
                else => |e| return e,
            };
        }

        fn destroy(s: *Scope, io: Io) void {
            Io.Dir.cwd().deleteDir(io, s.path) catch {};
        }

        /// zigproxy's --scope.
        fn option(s: *const Scope) []const u8 {
            return s.path;
        }

        /// The client's first argument, when intercepted.
        fn arg(s: *const Scope) []const u8 {
            return s.path;
        }

        fn cgroup2Root(io: Io, buf: []u8) ![]const u8 {
            const file = try Io.Dir.openFileAbsolute(io, "/proc/self/mounts", .{});
            defer file.close(io);
            var reader = file.reader(io, &.{});
            const len = try reader.interface.readSliceShort(buf);
            var lines = std.mem.tokenizeScalar(u8, buf[0..len], '\n');
            while (lines.next()) |l| {
                var fields = std.mem.tokenizeScalar(u8, l, ' ');
                _ = fields.next();
                const at = fields.next() orelse continue;
                if (std.mem.eql(u8, fields.next() orelse continue, "cgroup2")) return at;
            }
            return error.NoCgroup2;
        }
    },
    else => struct {
        fn create(_: *Scope, _: Io) !void {}
        fn destroy(_: *Scope, _: Io) void {}
        fn option(_: *const Scope) []const u8 {
            return client_name ++ ".exe";
        }
        fn arg(_: *const Scope) []const u8 {
            return "-";
        }
    },
};

const Usage = struct {
    cpu_ns: u64 = 0,
    rss: u64 = 0,
    peak_rss: u64 = 0,
    /// 0 where the system does not say.
    threads: u64 = 0,
};

/// zigproxy itself, running with a config of the benchmark's.
const Running = struct {
    child: std.process.Child,
    draining: Io.Future(void),

    fn start(io: Io, scope: *const Scope, json: []const u8, probe: net.IpAddress) !Running {
        try Io.Dir.cwd().writeFile(io, .{ .sub_path = config_name, .data = json });
        try Io.Dir.cwd().writeFile(io, .{ .sub_path = token_name, .data = control_token });
        var child = try std.process.spawn(io, .{
            .argv = &.{ options.program, "run", config_name, "--scope", scope.option(), "--control", control_port_text, "--control-token", token_name },
            .stdin = .ignore,
            .stdout = .ignore,
            // A line per connection: read, so the program never waits on
            // it, and only warnings and errors shown.
            .stderr = .pipe,
        });
        const draining = io.concurrent(drain, .{ io, child.stderr.? }) catch |err| {
            child.kill(io);
            return err;
        };
        var r: Running = .{ .child = child, .draining = draining };
        errdefer r.stop(io);
        // Intercepting once the probe port is blocked.
        var bufs: [2][24]u8 = undefined;
        const argv = [_][]const u8{ options.client, scope.arg(), "probe", ip(&bufs[0], probe), try std.fmt.bufPrint(&bufs[1], "{d}", .{probe.getPort()}), "0", "1", "0" };
        for (0..300) |_| {
            var p = try std.process.spawn(io, .{ .argv = &argv, .stdin = .ignore, .stdout = .pipe, .stderr = .ignore });
            var out: [64]u8 = undefined;
            var reader = p.stdout.?.reader(io, &.{});
            const n = try reader.interface.readSliceShort(&out);
            _ = try p.wait(io);
            if (std.mem.eql(u8, std.mem.trimEnd(u8, out[0..n], "\r\n"), "bytes=0")) return r;
            try io.sleep(.fromMilliseconds(200), .awake);
        }
        return error.NotIntercepting;
    }

    fn drain(io: Io, file: Io.File) void {
        var buf: [4096]u8 = undefined;
        var reader = file.reader(io, &buf);
        while (true) {
            // (Its lines are short: a longer one ends the reading too.)
            const line = reader.interface.takeDelimiterInclusive('\n') catch return;
            // All but the line per connection and debugging: a crash too.
            if (!std.mem.startsWith(u8, line, "info") and !std.mem.startsWith(u8, line, "debug"))
                std.debug.print("  zigproxy: {s}", .{line});
        }
    }

    fn stop(r: *Running, io: Io) void {
        if (builtin.os.tag == .linux) {
            _ = linux.kill(r.child.id.?, .TERM);
            _ = r.child.wait(io) catch {};
        } else r.child.kill(io);
        r.draining.await(io);
        Io.Dir.cwd().deleteFile(io, config_name) catch {};
        Io.Dir.cwd().deleteFile(io, token_name) catch {};
    }

    fn resetTiming(_: *const Running, io: Io) void {
        var buf: [1024]u8 = undefined;
        _ = call(io, "POST", "/api/timing/reset", &buf) catch |err|
            std.debug.print("  resetting zigproxy's timing: {t}\n", .{err});
    }

    fn readTiming(_: *const Running, io: Io) ?Timing {
        var buf: [16 * 1024]u8 = undefined;
        const body = call(io, "GET", "/api/timing", &buf) catch |err| {
            std.debug.print("  reading zigproxy's timing: {t}\n", .{err});
            return null;
        };
        return parseTiming(body) catch |err| {
            std.debug.print("  reading zigproxy's timing: {t}\n", .{err});
            return null;
        };
    }

    /// One request to zigproxy's control interface; the body of a 200.
    fn call(io: Io, method: []const u8, path: []const u8, buf: []u8) ![]const u8 {
        const addr: net.IpAddress = .{ .ip4 = .loopback(control_port) };
        const conn = try addr.connect(io, .{ .mode = .stream });
        defer conn.close(io);
        var w = conn.writer(io, &.{});
        var head_buf: [256]u8 = undefined;
        const head = try std.fmt.bufPrint(&head_buf, "{s} {s} HTTP/1.1\r\nHost: 127.0.0.1:{d}\r\nAuthorization: Bearer {s}\r\nContent-Length: 0\r\n\r\n", .{ method, path, control_port, control_token });
        try w.interface.writeAll(head);
        try w.interface.flush();
        var read_buf: [1024]u8 = undefined;
        var r = conn.reader(io, &read_buf);
        var len: usize = 0;
        while (len < buf.len) {
            const n = try r.interface.readSliceShort(buf[len..]);
            if (n == 0) break;
            len += n;
        }
        const text = buf[0..len];
        if (!std.mem.startsWith(u8, text, "HTTP/1.1 200")) return error.BadControlReply;
        const end = std.mem.indexOf(u8, text, "\r\n\r\n") orelse return error.BadControlReply;
        return text[end + 4 ..];
    }

    fn usage(r: *const Running, io: Io) Usage {
        return switch (builtin.os.tag) {
            .linux => linuxUsage(io, r.child.id.?) catch |err| {
                std.debug.print("  reading zigproxy's usage: {t}\n", .{err});
                return .{};
            },
            .windows => windowsUsage(r.child.id.?),
            else => .{},
        };
    }
};

fn linuxUsage(io: Io, pid: linux.pid_t) !Usage {
    var u: Usage = .{};
    var path_buf: [64]u8 = undefined;
    var buf: [16 * 1024]u8 = undefined;
    const stat = try readProc(io, try std.fmt.bufPrint(&path_buf, "/proc/{d}/stat", .{pid}), &buf);
    // Fields after the name: state is the first, utime the 12th, stime the 13th.
    var fields = std.mem.tokenizeScalar(u8, stat[(std.mem.lastIndexOfScalar(u8, stat, ')') orelse return error.BadStat) + 1 ..], ' ');
    var ticks: u64 = 0;
    var k: usize = 0;
    while (fields.next()) |f| : (k += 1) {
        if (k == 11 or k == 12) ticks += try std.fmt.parseInt(u64, f, 10);
        if (k == 12) break;
    }
    u.cpu_ns = ticks * (std.time.ns_per_s / 100); // USER_HZ
    const status = try readProc(io, try std.fmt.bufPrint(&path_buf, "/proc/{d}/status", .{pid}), &buf);
    var lines = std.mem.tokenizeScalar(u8, status, '\n');
    while (lines.next()) |l| {
        const colon = std.mem.indexOfScalar(u8, l, ':') orelse continue;
        var value = std.mem.tokenizeAny(u8, l[colon + 1 ..], " \t");
        const n = std.fmt.parseInt(u64, value.next() orelse continue, 10) catch continue;
        const key = l[0..colon];
        if (std.mem.eql(u8, key, "VmRSS")) u.rss = n * 1024;
        if (std.mem.eql(u8, key, "VmHWM")) u.peak_rss = n * 1024;
        if (std.mem.eql(u8, key, "Threads")) u.threads = n;
    }
    return u;
}

/// A file in /proc, which reports no size: read until its end.
fn readProc(io: Io, path: []const u8, buf: []u8) ![]u8 {
    const file = try Io.Dir.openFileAbsolute(io, path, .{});
    defer file.close(io);
    var reader = file.reader(io, &.{});
    return buf[0..try reader.interface.readSliceShort(buf)];
}

const win = struct {
    const HANDLE = std.os.windows.HANDLE;
    const FILETIME = extern struct { low: u32, high: u32 };
    const ProcessMemoryCounters = extern struct {
        cb: u32,
        page_fault_count: u32,
        peak_working_set: usize,
        working_set: usize,
        quota_peak_paged_pool: usize,
        quota_paged_pool: usize,
        quota_peak_non_paged_pool: usize,
        quota_non_paged_pool: usize,
        pagefile: usize,
        peak_pagefile: usize,
    };
    extern "kernel32" fn GetProcessTimes(h: HANDLE, creation: *FILETIME, exit: *FILETIME, kernel: *FILETIME, user: *FILETIME) callconv(.winapi) i32;
    extern "kernel32" fn K32GetProcessMemoryInfo(h: HANDLE, counters: *ProcessMemoryCounters, cb: u32) callconv(.winapi) i32;

    fn ticks(t: FILETIME) u64 {
        return @as(u64, t.high) << 32 | t.low;
    }
};

fn windowsUsage(h: std.os.windows.HANDLE) Usage {
    var u: Usage = .{};
    var c: win.FILETIME = undefined;
    var e: win.FILETIME = undefined;
    var k: win.FILETIME = undefined;
    var us: win.FILETIME = undefined;
    if (win.GetProcessTimes(h, &c, &e, &k, &us) != 0) u.cpu_ns = (win.ticks(k) + win.ticks(us)) * 100;
    var m: win.ProcessMemoryCounters = undefined;
    m.cb = @sizeOf(win.ProcessMemoryCounters);
    if (win.K32GetProcessMemoryInfo(h, &m, m.cb) != 0) {
        u.rss = m.working_set;
        u.peak_rss = m.peak_working_set;
    }
    return u;
}
