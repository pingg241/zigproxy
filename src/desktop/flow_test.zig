//! The app's main flow, driven through its interface with no window: add a
//! proxy, build a rule, start zigproxy, watch its state change, stop it.
//!
//! "zigproxy" here is the real control interface and engine, in this
//! process and without intercepting anything, so the test needs neither
//! administrator rights nor a driver. Clicks and typing go through the same
//! drawing and hit testing a window uses; only the fonts are fake.

const std = @import("std");
const Io = std.Io;
const testing = std.testing;
const core = @import("core");
const Engine = @import("engine").Engine;
const Control = @import("control");
const App = @import("App.zig");
const ui = @import("ui.zig");

/// Stands in for the platform: starts the control interface in-process
/// where Windows would start zigproxy elevated.
const Stub = struct {
    gpa: std.mem.Allocator,
    io: Io,
    engine: ?*Engine = null,
    control: Control = undefined,
    server: Io.net.Server = undefined,
    group: Io.Group = .init,
    starts: usize = 0,
    config_path: []const u8 = "",

    fn host(s: *Stub) App.Host {
        return .{ .ctx = s, .start = start, .exited = exited, .pick_program = pickProgram };
    }

    fn start(ctx: *anyopaque, launch: App.Launch) App.StartError!void {
        const s: *Stub = @ptrCast(@alignCast(ctx));
        s.launch(launch) catch return error.Failed;
    }

    fn launch(s: *Stub, l: App.Launch) !void {
        s.config_path = l.config;
        const e = try Engine.create(s.gpa, s.io, try s.loadConfig());
        errdefer e.destroy();
        const token = try Control.readToken(s.gpa, s.io, l.token);
        s.control = .init(s.gpa, s.io, e, l.config, null, 24010, token, request);
        s.server = try s.control.listen(s.io, l.port);
        errdefer s.server.deinit(s.io);
        try s.group.concurrent(s.io, Control.run, .{ &s.control, s.io, &s.server });
        s.engine = e;
        s.starts += 1;
    }

    fn loadConfig(s: *Stub) !core.Config {
        const text = try Io.Dir.cwd().readFileAlloc(s.io, s.config_path, s.gpa, .limited(1 << 20));
        defer s.gpa.free(text);
        var diag: core.Config.Diagnostic = .{};
        return core.Config.parse(s.gpa, text, &diag);
    }

    /// What zigproxy's main loop does when the control interface asks.
    fn serve(s: *Stub) !void {
        switch (requested.swap(0, .acq_rel)) {
            1 => s.halt(),
            2 => {
                try s.engine.?.reload(try s.loadConfig());
                s.control.noteReload(s.io, null);
            },
            else => {},
        }
    }

    fn halt(s: *Stub) void {
        const e = s.engine orelse return;
        s.group.cancel(s.io);
        s.server.deinit(s.io);
        e.destroy();
        s.engine = null;
    }

    fn exited(ctx: *anyopaque, _: []u8) ?[]const u8 {
        const s: *Stub = @ptrCast(@alignCast(ctx));
        return if (s.starts > 0 and s.engine == null) "" else null;
    }

    fn pickProgram(_: *anyopaque, buf: []u8) ?[]const u8 {
        const path = "C:\\Program Files\\Mozilla Firefox\\firefox.exe";
        @memcpy(buf[0..path.len], path);
        return buf[0..path.len];
    }
};

/// 1 to stop, 2 to reload: what a signal would have asked for.
var requested: std.atomic.Value(u8) = .init(0);

fn request(e: Control.Event) void {
    requested.store(switch (e) {
        .stop => 1,
        .reload => 2,
    }, .release);
}

/// Clicks and types the way a person would: by what is on screen.
const Driver = struct {
    u: ui.Ui,
    app: *App,

    fn frame(d: *Driver, in: ui.Input) void {
        d.u.begin(in, 1280, 800);
        d.app.frame(&d.u);
        d.u.end();
        d.app.runPending();
    }

    /// Where text starting with `label` is drawn in a fresh frame.
    fn find(d: *Driver, label: []const u8) ?ui.Rect {
        d.frame(.{});
        for (d.u.cmds.items) |c| switch (c) {
            .text => |t| if (std.mem.startsWith(u8, t.text, label)) return t.r,
            else => {},
        };
        return null;
    }

    fn shows(d: *Driver, label: []const u8) bool {
        return d.find(label) != null;
    }

    fn click(d: *Driver, label: []const u8) !void {
        const r = d.find(label) orelse {
            std.debug.print("nothing on screen reads \"{s}\"\n", .{label});
            return error.NotOnScreen;
        };
        const x = r.x + @divTrunc(r.w, 2);
        const y = r.y + @divTrunc(r.h, 2);
        d.frame(.{ .mouse_x = x, .mouse_y = y, .pressed = true });
        d.frame(.{ .mouse_x = x, .mouse_y = y });
    }

    /// Clicks the empty field showing `placeholder` and types into it.
    fn typeInto(d: *Driver, placeholder: []const u8, text: []const u8) !void {
        try d.click(placeholder);
        var in: ui.Input = .{};
        in.addText(text);
        d.frame(in);
    }
};

test "build a rule, start, watch the state change, stop" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const dir = dir_buf[0..try tmp.dir.realPath(io, &dir_buf)];
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const paths: App.Paths = .{
        .config = try std.fmt.allocPrint(arena, "{s}/config.json", .{dir}),
        .token = try std.fmt.allocPrint(arena, "{s}/control-token", .{dir}),
        .port = try std.fmt.allocPrint(arena, "{s}/control-port", .{dir}),
        .prefs = try std.fmt.allocPrint(arena, "{s}/desktop.txt", .{dir}),
    };

    var stub: Stub = .{ .gpa = gpa, .io = io };
    defer stub.halt();
    const app = try App.init(gpa, io, stub.host(), paths);
    defer app.deinit();
    var d: Driver = .{ .u = ui.testUi(), .app = app };
    defer d.u.deinit();

    // Nothing runs yet, and there is no configuration file.
    try testing.expect(d.shows("未运行"));
    try testing.expect(d.shows("zigproxy 没有在运行"));

    // A proxy, then a rule for two programs that uses it.
    try d.click("代理  0");
    try d.click("添加代理");
    try testing.expect(d.shows("SOCKS5 · 127.0.0.1:1080"));
    try d.click("规则链  0");
    try d.click("添加规则");
    try d.typeInto("如 chrome.exe", "curl");
    try d.click("浏览…");
    const rule = app.doc.rules.items[0];
    try testing.expectEqual(2, rule.processes.len);
    try testing.expectEqualStrings("curl", rule.processes[0]);
    try testing.expectEqualStrings("firefox.exe", rule.processes[1]);
    try testing.expect(rule.action == .proxy);
    try testing.expect(d.shows("有未保存的修改"));

    // Starting saves the file first, then zigproxy answers on its port.
    try d.click("启动");
    try testing.expectEqual(1, stub.starts);
    try testing.expectEqual(App.Core.starting, app.core);
    try testing.expect(!app.modified);
    const saved = try Io.Dir.cwd().readFileAlloc(io, paths.config, gpa, .limited(1 << 20));
    defer gpa.free(saved);
    try testing.expect(std.mem.indexOf(u8, saved, "\"processes\": [\"curl\", \"firefox.exe\"]") != null);

    app.tick();
    try testing.expectEqual(App.Core.running, app.core);
    try testing.expect(d.shows("正在拦截"));
    try testing.expect(d.shows("→ #1"));
    const before = app.state.?.value.generation;
    try testing.expectEqual(2, app.state.?.value.hits.len);

    // Change the rule while it runs: zigproxy reloads and says so.
    try d.click("阻断");
    try testing.expect(d.shows("保存并应用"));
    try d.click("保存并应用");
    try stub.serve();
    app.tick();
    try testing.expectEqual(before + 1, app.state.?.value.generation);
    try testing.expect(app.state.?.value.reload.ok);
    try testing.expect(d.shows("× 阻断"));
    try testing.expect(d.shows("已保存，zigproxy 正在用新配置"));

    // Stop: zigproxy goes away, and the app notices.
    try d.click("停止");
    try testing.expectEqual(App.Core.stopping, app.core);
    try stub.serve();
    app.tick();
    try testing.expectEqual(App.Core.stopped, app.core);
    try testing.expect(d.shows("未运行"));
    try testing.expect(d.shows("启动"));
}

test "the pages draw in both looks, with and without data" {
    const gpa = testing.allocator;
    const io = testing.io;
    var stub: Stub = .{ .gpa = gpa, .io = io };
    const app = try App.init(gpa, io, stub.host(), .{
        .config = "does-not-exist/config.json",
        .token = "does-not-exist/token",
        .port = "does-not-exist/port",
        .prefs = "does-not-exist/prefs",
    });
    defer app.deinit();
    var d: Driver = .{ .u = ui.testUi(), .app = app };
    defer d.u.deinit();
    for ([_]App.Theme{ .light, .dark }) |theme| {
        app.theme = theme;
        for ([_]App.Page{ .flows, .rules, .proxies, .settings }) |page| {
            app.page = page;
            d.frame(.{});
            try testing.expect(d.u.cmds.items.len > 10);
        }
    }
    app.addProxy();
    app.addRuleFor("C:\\Windows\\System32\\curl.exe");
    try testing.expectEqualStrings("curl.exe", app.doc.rules.items[0].processes[0]);
    try testing.expectEqual(App.Page.rules, app.page);
    d.frame(.{});
    try testing.expect(d.shows("curl.exe"));
}
