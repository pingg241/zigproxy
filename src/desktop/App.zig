//! The desktop app itself: its state, and every page drawn with `ui`. It
//! knows no platform. A backend gives it a window to draw into and a few
//! services (starting zigproxy with administrator rights, choosing a file),
//! and tests give it the same services without a window.
//!
//! zigproxy runs as its own elevated process; this app runs as the user.
//! It edits the configuration file, starts zigproxy with a control port and
//! a token file, and from then on talks to it only through the control
//! interface.

const App = @This();

const std = @import("std");
const Io = std.Io;
const net = Io.net;
const Allocator = std.mem.Allocator;
const Config = @import("core").Config;
const ui = @import("ui.zig");
const Doc = @import("Doc.zig");
const Client = @import("Client.zig");

const Ui = ui.Ui;
const Rect = ui.Rect;
const TextBuf = ui.TextBuf;
const State = Client.State;

/// Where the app keeps its files.
pub const Paths = struct {
    /// zigproxy's configuration, edited here.
    config: []const u8,
    /// The control token, written before each start.
    token: []const u8,
    /// The control port, so a restarted app finds a running zigproxy.
    port: []const u8,
    /// The app's own settings (the theme).
    prefs: []const u8,
};

/// How to start zigproxy.
pub const Launch = struct {
    config: []const u8,
    port: u16,
    token: []const u8,
};

pub const StartError = error{
    /// The user declined the request for administrator rights.
    Canceled,
    /// zigproxy's program is not where it should be.
    NotFound,
    Failed,
};

/// What the platform does for the app.
pub const Host = struct {
    ctx: *anyopaque,
    /// Starts zigproxy with administrator rights, in the background.
    start: *const fn (ctx: *anyopaque, launch: Launch) StartError!void,
    /// Null while the zigproxy this app started is running, or when it
    /// started none; once it has exited, the end of its log (maybe empty).
    exited: *const fn (ctx: *anyopaque, buf: []u8) ?[]const u8,
    /// Asks the user for a program; its path, or null if they cancel.
    pick_program: *const fn (ctx: *anyopaque, buf: []u8) ?[]const u8,
};

/// Work a click asks for that may block, as starting zigproxy (which asks
/// for administrator rights) or a file dialog does. It runs after the frame,
/// with the window already drawn: see `runPending`.
pub const Action = union(enum) {
    start,
    stop,
    reload,
    apply,
    /// Choose a program for the rule at this position.
    pick_program: usize,
};

pub const Page = enum { flows, rules, proxies, settings };
pub const Theme = enum { system, light, dark };
pub const Core = enum {
    stopped,
    /// Looking for one left running by an earlier session of the app.
    connecting,
    starting,
    running,
    stopping,
};

const Notice = struct {
    kind: enum { info, ok, err } = .info,
    buf: [600]u8 = undefined,
    len: usize = 0,

    fn text(n: *const Notice) []const u8 {
        return n.buf[0..n.len];
    }
};

/// How long a starting zigproxy has to answer.
const start_timeout_ms = 20_000;

gpa: Allocator,
io: Io,
host: Host,
paths: Paths,
doc: *Doc,
/// Changed since loaded or saved.
modified: bool = false,
/// Whether the configuration file exists; it is written before a start.
file_exists: bool = false,
/// The file's text when it could not be read as a configuration; it is
/// kept beside the new one when the app first saves.
unreadable: ?[]u8 = null,

page: Page = .flows,
theme: Theme = .system,
/// The system's preference, from the backend.
system_dark: bool = false,

core: Core = .stopped,
client: ?Client = null,
/// When the current start was requested.
started_at: i64 = 0,
state: ?std.json.Parsed(State) = null,
/// Throughput, from successive totals: bytes per second each way.
rate: struct { at_ms: i64 = 0, sent: u64 = 0, received: u64 = 0, up: u64 = 0, down: u64 = 0 } = .{},
notice: Notice = .{},
pending: ?Action = null,

filter: TextBuf = .{},
verdict_filter: usize = 0,
active_only: bool = false,
flows_scroll: i32 = 0,

/// The rule being edited, and its fields as text.
rule: ?usize = null,
rule_processes: TextBuf = .{},
rule_hosts: TextBuf = .{},
rule_ports: TextBuf = .{},
rules_scroll: i32 = 0,

/// The proxy being edited, by position, and its fields as text.
proxy: ?usize = null,
proxy_name: TextBuf = .{},
proxy_host: TextBuf = .{},
proxy_port: TextBuf = .{},
proxy_user: TextBuf = .{},
proxy_pass: TextBuf = .{},
proxy_hops: TextBuf = .{},
proxies_scroll: i32 = 0,

relay_port: TextBuf = .{},

pub fn init(gpa: Allocator, io: Io, host: Host, paths: Paths) !*App {
    const app = try gpa.create(App);
    errdefer gpa.destroy(app);
    app.* = .{ .gpa = gpa, .io = io, .host = host, .paths = paths, .doc = undefined };
    try app.loadConfig();
    app.loadPrefs();
    var buf: [8]u8 = undefined;
    app.relay_port = .init(std.fmt.bufPrint(&buf, "{d}", .{app.doc.relay.tcp_port}) catch "");
    app.reconnect();
    return app;
}

pub fn deinit(app: *App) void {
    if (app.state) |*s| s.deinit();
    if (app.unreadable) |t| app.gpa.free(t);
    app.doc.destroy();
    app.gpa.destroy(app);
}

pub fn now(app: *const App) i64 {
    return Io.Clock.real.now(app.io).toMilliseconds();
}

fn say(app: *App, kind: @FieldType(Notice, "kind"), comptime f: []const u8, args: anytype) void {
    app.notice.kind = kind;
    app.notice.len = if (std.fmt.bufPrint(&app.notice.buf, f, args)) |m| m.len else |_| app.notice.buf.len;
}

// ------------------------------------------------------------------ files ---

fn loadConfig(app: *App) Allocator.Error!void {
    const text = Io.Dir.cwd().readFileAlloc(app.io, app.paths.config, app.gpa, .limited(1 << 20)) catch |err| {
        app.doc = try Doc.create(app.gpa);
        if (err != error.FileNotFound)
            app.say(.err, "无法读取配置文件 {s}：{t}", .{ app.paths.config, err });
        return;
    };
    app.file_exists = true;
    app.doc = Doc.load(app.gpa, text) catch |err| {
        if (err == error.OutOfMemory) {
            app.gpa.free(text);
            return error.OutOfMemory;
        }
        app.unreadable = text;
        app.doc = try Doc.create(app.gpa);
        app.say(.err, "配置文件不是有效的 JSON。保存时原文件会留在旁边，名为 .bak。", .{});
        return;
    };
    app.gpa.free(text);
}

/// A small file's text, trimmed, copied into `buf`.
fn readSmall(app: *App, path: []const u8, buf: []u8) ?[]const u8 {
    const text = Io.Dir.cwd().readFileAlloc(app.io, path, app.gpa, .limited(buf.len)) catch return null;
    defer app.gpa.free(text);
    const t = std.mem.trim(u8, text, " \t\r\n");
    @memcpy(buf[0..t.len], t);
    return buf[0..t.len];
}

fn loadPrefs(app: *App) void {
    var buf: [64]u8 = undefined;
    const t = app.readSmall(app.paths.prefs, &buf) orelse return;
    app.theme = std.meta.stringToEnum(Theme, t) orelse .system;
}

fn savePrefs(app: *App) void {
    Io.Dir.cwd().writeFile(app.io, .{ .sub_path = app.paths.prefs, .data = @tagName(app.theme) }) catch {};
}

/// Checks and writes the configuration. Returns whether it was written.
pub fn save(app: *App) bool {
    var diag: Config.Diagnostic = .{};
    const ok = app.doc.check(app.gpa, &diag) catch false;
    if (!ok) {
        app.say(.err, "没有保存：{s}", .{diag.message()});
        return false;
    }
    const text = app.doc.toJson(app.gpa) catch {
        app.say(.err, "没有保存：内存不足", .{});
        return false;
    };
    defer app.gpa.free(text);
    if (app.unreadable) |old| {
        const bak = std.fmt.allocPrint(app.gpa, "{s}.bak", .{app.paths.config}) catch return false;
        defer app.gpa.free(bak);
        Io.Dir.cwd().writeFile(app.io, .{ .sub_path = bak, .data = old }) catch |err| {
            app.say(.err, "没有保存：无法备份原文件（{t}）", .{err});
            return false;
        };
        app.gpa.free(old);
        app.unreadable = null;
    }
    Io.Dir.cwd().writeFile(app.io, .{ .sub_path = app.paths.config, .data = text }) catch |err| {
        app.say(.err, "没有保存：{s}（{t}）", .{ app.paths.config, err });
        return false;
    };
    app.file_exists = true;
    app.modified = false;
    return true;
}

/// Saves, and has a running zigproxy pick the change up.
pub fn apply(app: *App) void {
    if (!app.save()) return;
    if (app.core == .running) {
        if (app.client) |c| c.reload(app.gpa, app.io) catch |err| {
            app.say(.err, "已保存，但没能通知 zigproxy 重新加载（{t}）", .{err});
            return;
        };
        app.say(.ok, "已保存，zigproxy 正在用新配置", .{});
    } else app.say(.ok, "已保存", .{});
}

// ---------------------------------------------------------------- zigproxy ---

/// Finds a zigproxy that an earlier session of the app left running.
fn reconnect(app: *App) void {
    var pbuf: [16]u8 = undefined;
    const ptext = app.readSmall(app.paths.port, &pbuf) orelse return;
    const port = std.fmt.parseInt(u16, ptext, 10) catch return;
    var tbuf: [128]u8 = undefined;
    const t = app.readSmall(app.paths.token, &tbuf) orelse return;
    if (t.len != 32) return;
    app.client = .{ .port = port, .token = t[0..32].* };
    app.core = .connecting;
    app.tick();
}

/// A port nothing listens on, for the control interface.
fn freePort(io: Io) !u16 {
    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    var server = try addr.listen(io, .{});
    defer server.deinit(io);
    return server.socket.address.getPort();
}

pub fn start(app: *App) void {
    if (app.core != .stopped) return;
    if ((app.modified or !app.file_exists) and !app.save()) {
        app.page = .rules;
        return;
    }
    const port = freePort(app.io) catch |err| {
        app.say(.err, "找不到空闲的本机端口（{t}）", .{err});
        return;
    };
    var raw: [16]u8 = undefined;
    app.io.random(&raw);
    const token = std.fmt.bytesToHex(raw, .lower);
    Io.Dir.cwd().writeFile(app.io, .{ .sub_path = app.paths.token, .data = &token }) catch |err| {
        app.say(.err, "无法写入 {s}（{t}）", .{ app.paths.token, err });
        return;
    };
    var pbuf: [8]u8 = undefined;
    const ptext = std.fmt.bufPrint(&pbuf, "{d}\n", .{port}) catch unreachable;
    Io.Dir.cwd().writeFile(app.io, .{ .sub_path = app.paths.port, .data = ptext }) catch |err| {
        app.say(.err, "无法写入 {s}（{t}）", .{ app.paths.port, err });
        return;
    };
    app.host.start(app.host.ctx, .{ .config = app.paths.config, .port = port, .token = app.paths.token }) catch |err| {
        switch (err) {
            error.Canceled => app.say(.info, "没有启动：拦截流量需要管理员权限。", .{}),
            error.NotFound => app.say(.err, "找不到 zigproxy 程序，它应该和本程序在同一个文件夹里。", .{}),
            error.Failed => app.say(.err, "zigproxy 没能启动。", .{}),
        }
        return;
    };
    app.client = .{ .port = port, .token = token };
    app.core = .starting;
    app.started_at = app.now();
    app.notice.len = 0;
}

pub fn stop(app: *App) void {
    const c = app.client orelse return;
    if (app.core != .running) return;
    c.stop(app.gpa, app.io) catch |err| switch (err) {
        error.Unreachable => return app.gone(),
        else => {
            app.say(.err, "zigproxy 没有接受停止请求（{t}）", .{err});
            return;
        },
    };
    app.core = .stopping;
}

pub fn reload(app: *App) void {
    const c = app.client orelse return;
    c.reload(app.gpa, app.io) catch |err| {
        app.say(.err, "没能重新加载（{t}）", .{err});
        return;
    };
    app.say(.info, "已请求重新读取配置文件", .{});
}

/// Asks zigproxy how it is doing; the backend calls this about once a
/// second, and after each action.
pub fn tick(app: *App) void {
    const c = app.client orelse return;
    const parsed = c.state(app.gpa, app.io) catch |err| switch (err) {
        error.Unreachable => {
            if (app.core == .starting) {
                var buf: [400]u8 = undefined;
                if (app.host.exited(app.host.ctx, &buf)) |tail| {
                    app.dropClient();
                    if (tail.len > 0)
                        app.say(.err, "zigproxy 没能启动：{s}", .{tail})
                    else
                        app.say(.err, "zigproxy 没能启动。", .{});
                } else if (app.now() - app.started_at > start_timeout_ms) {
                    app.dropClient();
                    app.say(.err, "zigproxy 启动后一直没有回应。", .{});
                }
                return;
            }
            return app.gone();
        },
        error.Unauthorized => {
            app.dropClient();
            app.say(.err, "控制端口上的程序不接受这个令牌。", .{});
            return;
        },
        error.BadResponse, error.OutOfMemory => return,
    };
    if (app.state) |*s| s.deinit();
    app.state = parsed;
    app.measureRate(&app.state.?.value);
    if (app.core != .stopping) app.core = .running;
}

/// Throughput since the previous state. A restarted core starts its totals
/// again from zero, which reads as no traffic rather than a negative rate.
fn measureRate(app: *App, s: *const State) void {
    const t = s.totals;
    const r = &app.rate;
    const dt = s.now_ms - r.at_ms;
    if (r.at_ms > 0 and dt > 0) {
        const ms: u64 = @intCast(dt);
        r.up = if (t.sent >= r.sent) (t.sent - r.sent) * 1000 / ms else 0;
        r.down = if (t.received >= r.received) (t.received - r.received) * 1000 / ms else 0;
    } else if (dt < 0 or r.at_ms == 0) {
        r.up = 0;
        r.down = 0;
    }
    if (dt != 0 or r.at_ms == 0) {
        r.at_ms = s.now_ms;
        r.sent = t.sent;
        r.received = t.received;
    }
}

/// zigproxy stopped answering.
fn gone(app: *App) void {
    const was = app.core;
    var buf: [400]u8 = undefined;
    const tail = app.host.exited(app.host.ctx, &buf);
    app.dropClient();
    if (was == .running) {
        if (tail) |t| if (t.len > 0) return app.say(.err, "zigproxy 已退出：{s}", .{t});
        app.say(.err, "zigproxy 已退出。", .{});
    }
}

fn dropClient(app: *App) void {
    app.client = null;
    app.core = .stopped;
    if (app.state) |*s| s.deinit();
    app.state = null;
    app.rate = .{};
}

/// Runs the action the last frame asked for, if any.
pub fn runPending(app: *App) void {
    const action = app.pending orelse return;
    app.pending = null;
    switch (action) {
        .start => app.start(),
        .stop => app.stop(),
        .reload => app.reload(),
        .apply => app.apply(),
        .pick_program => |i| {
            var buf: [1024]u8 = undefined;
            const path = app.host.pick_program(app.host.ctx, &buf) orelse return;
            if (!same(app.rule, i) or i >= app.doc.rules.items.len) return;
            app.addProgram(i, basename(path));
        },
    }
}

/// Adds a program to a rule's list, as if typed at the end.
fn addProgram(app: *App, i: usize, name: []const u8) void {
    var t = app.rule_processes;
    if (std.mem.trim(u8, t.slice(), " ").len > 0) {
        t.caret = t.len;
        var in: ui.Input = .{};
        in.addText(", ");
        in.addText(name);
        _ = t.edit(&in);
    } else t.set(name);
    app.rule_processes = t;
    const rule = &app.doc.rules.items[i];
    rule.processes = Doc.splitList(app.doc.allocator(), t.slice()) catch rule.processes;
    app.modified = true;
}

// ------------------------------------------------------------------ edits ---

fn same(a: ?usize, b: usize) bool {
    return if (a) |x| x == b else false;
}

fn basename(path: []const u8) []const u8 {
    const i = std.mem.lastIndexOfAny(u8, path, "/\\") orelse return path;
    return path[i + 1 ..];
}

/// Adds a rule at the top for a program, and opens it.
pub fn addRuleFor(app: *App, exe: []const u8) void {
    const a = app.doc.allocator();
    const name = a.dupe(u8, basename(exe)) catch return;
    const list = a.alloc([]const u8, 1) catch return;
    list[0] = name;
    const action: Doc.Action = if (app.doc.proxies.items.len > 0) .proxy else .direct;
    app.doc.rules.insert(a, 0, .{ .processes = list, .action = action }) catch return;
    app.modified = true;
    app.page = .rules;
    app.selectRule(0);
}

pub fn addRule(app: *App) void {
    const action: Doc.Action = if (app.doc.proxies.items.len > 0) .proxy else .direct;
    app.doc.rules.append(app.doc.allocator(), .{ .action = action }) catch return;
    app.modified = true;
    app.selectRule(app.doc.rules.items.len - 1);
}

fn selectRule(app: *App, i: ?usize) void {
    app.rule = i;
    const index = i orelse return;
    const r = &app.doc.rules.items[index];
    const a = app.doc.allocator();
    app.rule_processes = .init(Doc.joinList(a, r.processes) catch "");
    app.rule_hosts = .init(Doc.joinList(a, r.hosts) catch "");
    app.rule_ports = .init(Doc.joinList(a, r.ports) catch "");
}

pub fn addProxy(app: *App) void {
    const id = app.doc.nextProxyId();
    app.doc.proxies.append(app.doc.allocator(), .{ .id = id, .host = "127.0.0.1", .port = 1080 }) catch return;
    app.modified = true;
    app.selectProxy(app.doc.proxies.items.len - 1);
}

fn selectProxy(app: *App, i: ?usize) void {
    app.proxy = i;
    const index = i orelse return;
    const p = &app.doc.proxies.items[index];
    app.proxy_name = .init(p.name);
    app.proxy_host = .init(p.host);
    var buf: [8]u8 = undefined;
    app.proxy_port = .init(if (p.port == 0) "" else std.fmt.bufPrint(&buf, "{d}", .{p.port}) catch "");
    app.proxy_user = .init(p.username orelse "");
    app.proxy_pass = .init(p.password orelse "");
    var hops: [64]u8 = undefined;
    var w: Io.Writer = .fixed(&hops);
    for (p.hops, 0..) |h, j| w.print("{s}{d}", .{ if (j == 0) "" else ", ", h }) catch break;
    app.proxy_hops = .init(w.buffered());
}

// ------------------------------------------------------------- the window ---

pub fn dark(app: *const App) bool {
    return switch (app.theme) {
        .system => app.system_dark,
        .light => false,
        .dark => true,
    };
}

pub fn palette(app: *const App) *const ui.Palette {
    return if (app.dark()) &ui.dark else &ui.light;
}

/// Margin at the window's sides.
fn side(u: *const Ui) i32 {
    return u.px(28);
}

/// Draws the whole window and handles what was clicked or typed.
pub fn frame(app: *App, u: *Ui) void {
    u.pal = app.palette();
    u.fill(u.size, u.pal.bg);
    var r = u.size;
    app.header(u, r.takeTop(u.px(64)));
    u.hline(r.x, r.right(), r.y, u.pal.line);
    app.figures(u, r.takeTop(u.px(108)));
    app.tabs(u, r.takeTop(u.px(42)));
    u.hline(r.x, r.right(), r.y, u.pal.soft);
    app.notices(u, &r);
    switch (app.page) {
        .flows => app.flowsPage(u, r),
        .rules => app.rulesPage(u, r),
        .proxies => app.proxiesPage(u, r),
        .settings => app.settingsPage(u, r),
    }
}

fn header(app: *App, u: *Ui, area: Rect) void {
    const p = u.pal;
    var r = area.inset(side(u), 0);

    u.text(r.takeLeft(u.measure(.mono_bold, "zigproxy")), "zigproxy", .mono_bold, p.ink, .left);
    u.text(r.takeLeft(u.measure(.mono_bold, "/") + u.px(22)), "/", .mono_bold, p.proxy, .left);

    // Actions, from the right edge.
    const h = u.px(32);
    const by = r.y + @divTrunc(r.h - h, 2);
    const modified = app.modified;
    switch (app.core) {
        .stopped => {
            const w = u.buttonWidth("启动");
            const b = r.takeRight(w);
            if (u.button(.{ .x = b.x, .y = by, .w = w, .h = h }, "启动", if (modified) .outline else .solid)) app.pending = .start;
        },
        .running => {
            const sw = u.buttonWidth("停止");
            const sb = r.takeRight(sw);
            if (u.button(.{ .x = sb.x, .y = by, .w = sw, .h = h }, "停止", if (modified) .outline else .solid)) app.pending = .stop;
            _ = r.takeRight(u.px(8));
            const rw = u.buttonWidth("重新加载");
            const rb = r.takeRight(rw);
            if (u.button(.{ .x = rb.x, .y = by, .w = rw, .h = h }, "重新加载", .outline)) app.pending = .reload;
        },
        .connecting, .starting, .stopping => {
            const busy = switch (app.core) {
                .stopping => "正在停止…",
                else => "正在启动…",
            };
            u.text(r.takeRight(u.measure(.small, busy)), busy, .small, p.muted, .right);
        },
    }
    if (modified) {
        _ = r.takeRight(u.px(8));
        const caption = if (app.core == .running) "保存并应用" else "保存";
        const w = u.buttonWidth(caption);
        const b = r.takeRight(w);
        if (u.button(.{ .x = b.x, .y = by, .w = w, .h = h }, caption, .solid)) app.pending = .apply;
        _ = r.takeRight(u.px(12));
        u.text(r.takeRight(u.measure(.small, "有未保存的修改")), "有未保存的修改", .small, p.proxy, .right);
    }
    _ = r.takeRight(u.px(16));
    if (app.core == .running) {
        const cfg = app.paths.config;
        const cw = u.measure(.mono, cfg);
        if (r.w - cw > u.px(600)) {
            u.text(r.takeRight(cw), cfg, .mono, p.muted, .right);
            _ = r.takeRight(u.px(16));
        }
    }

    // Status: a square that is filled while traffic is being intercepted.
    const s = u.px(8);
    const mark = r.takeLeft(s + u.px(10));
    const sq: Rect = .{ .x = mark.x, .y = r.y + @divTrunc(r.h - s, 2), .w = s, .h = s };
    const running = app.core == .running;
    if (running) u.fill(sq, if (p.dark) p.proxy else p.ink) else u.frame(sq, p.muted);
    const status = switch (app.core) {
        .running => "正在拦截",
        .starting, .connecting => "正在启动",
        .stopping => "正在停止",
        .stopped => "未运行",
    };
    u.text(r.takeLeft(u.measure(.body_bold, status)), status, .body_bold, if (running) p.ink else p.muted, .left);
    if (app.state) |*st| {
        const s_ = st.value;
        const uptime = app.duration(u, s_.now_ms - s_.started_ms);
        const info = u.fmt("  ·  已运行 {s}  ·  {s} · {s}  ·  中继 :{d}", .{ uptime, s_.platform, s_.redirect, s_.relay_port });
        u.text(r, info, .small, p.muted, .left);
    } else if (app.core == .stopped) {
        u.text(r, u.fmt("  ·  {s}", .{app.paths.config}), .small, p.muted, .left);
    }
}

fn figures(app: *App, u: *Ui, area: Rect) void {
    const p = u.pal;
    var r = area.inset(side(u), u.px(16));
    const labels = [_][]const u8{ "活动连接", "经代理", "直连", "已阻断", "吞吐" };
    var values: [5][]const u8 = .{ "—", "—", "—", "—", "—" };
    var notes: [5][]const u8 = .{ "", "", "", "", "" };
    if (app.state) |*st| {
        const s = st.value;
        var tcp: u64 = 0;
        var udp: u64 = 0;
        for (s.flows) |f| {
            if (f.end_ms != 0) continue;
            if (f.udp) udp += 1 else tcp += 1;
        }
        const all = s.totals.proxy + s.totals.direct + s.totals.block;
        const unmatched: ?u64 = if (s.hits.len == app.doc.rules.items.len + 1) s.hits[s.hits.len - 1] else null;
        values = .{
            app.count(u, tcp + udp),
            app.count(u, s.totals.proxy),
            app.count(u, s.totals.direct),
            app.count(u, s.totals.block),
            u.fmt("{s}/s", .{app.bytes(u, app.rate.down)}),
        };
        notes = .{
            u.fmt("tcp {d} · udp {d}", .{ tcp, udp }),
            if (all > 0) u.fmt("占 {d}%", .{(s.totals.proxy * 100 + all / 2) / all}) else "占 0%",
            if (unmatched) |n| u.fmt("含未匹配 {s}", .{app.count(u, n)}) else "",
            "本次运行",
            u.fmt("↑ {s}/s", .{app.bytes(u, app.rate.up)}),
        };
    }
    const colors = [_]ui.Color{ p.ink, p.proxy, p.ink, p.ink, p.ink };
    const w = @divTrunc(r.w, @as(i32, labels.len));
    for (labels, values, notes, colors, 0..) |name, value, note, color, i| {
        var cell = r.takeLeft(if (i + 1 == labels.len) r.w else w);
        if (i > 0) {
            u.vline(cell.x, cell.y, cell.bottom(), p.soft);
            cell = cell.inset(u.px(16), 0);
        }
        u.text(cell.takeTop(u.px(18)), name, .small, p.muted, .left);
        u.text(cell.takeTop(u.px(38)), value, .figure, if (app.state == null) p.muted else color, .left);
        u.text(cell, note, .mono, p.muted, .left);
    }
}

fn tabs(app: *App, u: *Ui, area: Rect) void {
    const p = u.pal;
    var r = area.inset(side(u), 0);
    const names = [_][]const u8{ "连接", "规则链", "代理", "设置" };
    for (names, 0..) |name, i| {
        const page: Page = @fromBackingInt(@intCast(i));
        const caption = switch (page) {
            .rules => u.fmt("{s}  {d}", .{ name, app.doc.rules.items.len }),
            .proxies => u.fmt("{s}  {d}", .{ name, app.doc.proxies.items.len }),
            else => name,
        };
        const on = app.page == page;
        const tab = r.takeLeft(u.measure(.body_bold, caption) + u.px(4));
        _ = r.takeLeft(u.px(28));
        if (u.hovered(tab)) u.cursor = .hand;
        u.text(tab, caption, if (on) .body_bold else .body, if (on) p.ink else p.muted, .left);
        if (on) u.fill(.{ .x = tab.x, .y = tab.bottom() - u.px(2), .w = tab.w - u.px(4), .h = u.px(2) }, if (p.dark) p.proxy else p.ink);
        if (u.clicked(tab)) app.page = page;
    }
    // A quick switch between the two looks; the settings page has all three.
    const other = if (app.dark()) "浅色" else "深色";
    const w = u.measure(.small, other) + u.px(16);
    const b = r.takeRight(w);
    if (u.button(b, other, .quiet)) {
        app.theme = if (app.dark()) .light else .dark;
        app.savePrefs();
    }
}

fn notices(app: *App, u: *Ui, r: *Rect) void {
    const p = u.pal;
    var lines: [2]struct { color: ui.Color, text: []const u8, dismiss: bool } = undefined;
    var n: usize = 0;
    if (app.state) |*st| if (!st.value.reload.ok) {
        lines[n] = .{ .color = p.danger, .text = u.fmt("重新加载失败，仍在用之前的配置：{s}", .{st.value.reload.message}), .dismiss = false };
        n += 1;
    };
    if (app.notice.len > 0) {
        lines[n] = .{
            .color = switch (app.notice.kind) {
                .err => p.danger,
                .ok => p.direct,
                .info => p.muted,
            },
            .text = app.notice.text(),
            .dismiss = true,
        };
        n += 1;
    }
    for (lines[0..n]) |l| {
        var bar = r.takeTop(u.px(36));
        u.fill(bar, p.panel);
        u.fill(.{ .x = bar.x, .y = bar.y, .w = u.px(3), .h = bar.h }, l.color);
        u.hline(bar.x, bar.right(), bar.bottom() - 1, p.soft);
        bar = bar.inset(side(u), 0);
        if (l.dismiss) {
            const close = bar.takeRight(u.px(28));
            if (u.button(close, "×", .quiet)) app.notice.len = 0;
        }
        u.text(bar, l.text, .small, if (l.color == p.muted) p.ink else l.color, .left);
    }
}

// ------------------------------------------------------------------ flows ---

fn matchesFilter(app: *const App, f: *const State.Flow) bool {
    switch (app.verdict_filter) {
        1 => if (f.verdict != .proxy) return false,
        2 => if (f.verdict != .direct) return false,
        3 => if (f.verdict != .block) return false,
        else => {},
    }
    if (app.active_only and f.end_ms != 0) return false;
    const q = std.mem.trim(u8, app.filter.slice(), " ");
    if (q.len == 0) return true;
    return contains(f.exe, q) or contains(f.host, q) or contains(f.dst, q);
}

/// Whether `hay` contains `needle`, ignoring ASCII case.
fn contains(hay: []const u8, needle: []const u8) bool {
    if (needle.len > hay.len) return false;
    var i: usize = 0;
    while (i + needle.len <= hay.len) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(hay[i..][0..needle.len], needle)) return true;
    }
    return false;
}

fn flowsPage(app: *App, u: *Ui, area: Rect) void {
    const p = u.pal;
    var r = area;
    // Beside the connections, when there is room: the rules and proxies
    // they went through.
    if (area.w >= u.px(1100)) app.overview(u, r.takeRight(u.px(340)));
    r = r.inset(side(u), 0);
    _ = r.takeTop(u.px(14));

    var bar = r.takeTop(u.px(32));
    _ = app.field(u, "filter", bar.takeLeft(u.px(280)), &app.filter, .{
        .placeholder = "按进程、主机、端口筛选",
        .boxed = false,
        .search = true,
    });
    _ = bar.takeLeft(u.px(12));
    const opts = [_][]const u8{ "全部", "代理", "直连", "阻断" };
    if (u.segmented(bar.takeLeft(u.segmentedWidth(&opts)), &opts, app.verdict_filter)) |i| app.verdict_filter = i;
    _ = bar.takeLeft(u.px(16));
    _ = u.checkbox(bar.takeLeft(u.px(100)), "只看活动的", &app.active_only);

    const flows: []const State.Flow = if (app.state) |*st| st.value.flows else &.{};
    var shown: usize = 0;
    for (flows) |*f| {
        if (app.matchesFilter(f)) shown += 1;
    }
    if (flows.len > 0) u.text(bar, u.fmt("{d} / {d}", .{ shown, flows.len }), .mono, p.muted, .right);
    _ = r.takeTop(u.px(14));

    // Columns: mark, program, destination, rule, route, traffic, time.
    const cols = Columns.layout(u, r.w);
    const head = r.takeTop(u.px(26));
    const names = [_][]const u8{ "", "进程", "目的地", "规则", "去向", "↑ / ↓", "时长" };
    for (names, 0..) |name, i| {
        u.text(cols.cell(head, i), name, .small, p.muted, if (i >= 5) .right else .left);
    }
    u.hline(r.x, r.right(), r.y, if (p.dark) p.line else p.ink);

    if (app.state == null) {
        const msg = switch (app.core) {
            .stopped => "zigproxy 没有在运行。启动后，经过它的每条连接都会列在这里。",
            else => "正在等待 zigproxy 回应…",
        };
        u.text(r.takeTop(u.px(56)), msg, .body, p.muted, .left);
        return;
    }
    if (shown == 0) {
        u.text(r.takeTop(u.px(56)), if (flows.len == 0) "还没有连接经过 zigproxy。" else "没有符合筛选条件的连接。", .body, p.muted, .left);
        return;
    }

    const row_h = u.px(34);
    const content_h = @as(i32, @intCast(shown)) * row_h;
    u.scroll(r, content_h, &app.flows_scroll);
    u.clip(r);
    defer u.unclip();
    var y = r.y - app.flows_scroll;
    const now_ms = app.state.?.value.now_ms;
    for (flows) |*f| {
        if (!app.matchesFilter(f)) continue;
        defer y += row_h;
        if (y + row_h < r.y or y > r.bottom()) continue;
        const row: Rect = .{ .x = r.x, .y = y, .w = r.w, .h = row_h };
        const hot = u.hovered(row);
        if (hot) u.fill(row, p.hover);
        u.hline(row.x, row.right(), row.bottom() - 1, p.faint);
        const closed = f.end_ms != 0;
        const ink = if (closed) p.muted else p.ink;

        const mark = cols.cell(row, 0);
        u.routeMark(mark.x, mark.y + @divTrunc(mark.h, 2), switch (f.verdict) {
            .proxy => .proxy,
            .direct => .direct,
            .block => .block,
        });
        var prog = cols.cell(row, 1);
        const exe = if (f.exe.len > 0) basename(f.exe) else "（未知程序）";
        const pid = u.fmt("{d}", .{f.pid});
        const pid_w = u.measure(.mono, pid);
        const name_w = @min(u.measure(.body, exe), prog.w - pid_w - u.px(8));
        u.text(prog.takeLeft(name_w), exe, .body, ink, .left);
        _ = prog.takeLeft(u.px(8));
        u.text(prog, pid, .mono, p.muted, .left);

        const dest = if (f.host.len > 0) u.fmt("{s}:{d}", .{ f.host, f.port }) else u.fmt("{s}:{d}", .{ f.dst, f.port });
        const dest_text = if (f.udp) u.fmt("{s}  udp", .{dest}) else dest;
        if (f.verdict == .block or f.failed)
            u.struck(cols.cell(row, 2), dest_text, .mono, p.block, .left)
        else
            u.text(cols.cell(row, 2), dest_text, .mono, ink, .left);

        const rule = if (f.rule >= 0) u.fmt("#{d}", .{f.rule + 1}) else "—";
        u.text(cols.cell(row, 3), rule, .mono, p.muted, .left);

        const route = switch (f.verdict) {
            .proxy => u.fmt("→ {s}", .{f.via}),
            .direct => if (f.fallback) "直连（回退）" else "直连",
            .block => if (f.fallback) "× 阻断（UDP 无法走代理）" else "× 阻断",
        };
        u.text(cols.cell(row, 4), if (f.failed) u.fmt("{s}，失败", .{route}) else route, .small, switch (f.verdict) {
            .proxy => p.proxy,
            .direct => p.direct,
            .block => p.block,
        }, .left);

        u.text(cols.cell(row, 5), u.fmt("{s} / {s}", .{ app.bytes(u, f.sent), app.bytes(u, f.received) }), .mono, ink, .right);

        const time = cols.cell(row, 6);
        if (hot and f.exe.len > 0) {
            if (u.button(time, "加规则", .quiet)) app.addRuleFor(f.exe);
        } else {
            const end = if (closed) f.end_ms else now_ms;
            u.text(time, app.duration(u, end - f.start_ms), .mono, p.muted, .right);
        }
    }
}

/// The rule chain and the proxies, at a glance, beside the connections.
fn overview(app: *App, u: *Ui, area: Rect) void {
    const p = u.pal;
    u.fill(area, p.panel);
    u.vline(area.x, area.y, area.bottom(), p.soft);
    u.clip(area);
    defer u.unclip();
    var c = area.inset(u.px(22), 0);
    _ = c.takeTop(u.px(16));

    var head = c.takeTop(u.px(22));
    const edit_w = u.measure(.small, "编辑") + u.px(12);
    if (u.button(head.takeRight(edit_w), "编辑", .quiet)) app.page = .rules;
    u.text(head, "规则（自上而下，首个命中生效）", .body_bold, p.ink, .left);
    _ = c.takeTop(u.px(8));
    u.hline(c.x, c.right(), c.y, p.soft);

    const hits: []const u64 = if (app.state) |*st| st.value.hits else &.{};
    const n = app.doc.rules.items.len;
    const row_h = u.px(46);
    for (app.doc.rules.items, 0..) |*rule, i| {
        const what = if (rule.processes.len > 0) app.join(u, rule.processes) else "任何程序";
        var name_buf: [16]u8 = undefined;
        const action = if (!rule.enabled) "已停用" else switch (rule.action) {
            .proxy => if (app.doc.target(rule)) |t| t.label(&name_buf) else "（没有代理）",
            .direct => "直连",
            .block => "阻断",
        };
        const color = if (!rule.enabled) p.muted else switch (rule.action) {
            .proxy => p.proxy,
            .direct => p.direct,
            .block => p.block,
        };
        const detail = u.fmt("{s} · {s}", .{
            if (rule.hosts.len > 0) app.join(u, rule.hosts) else "任意主机",
            if (rule.ports.len > 0) app.join(u, rule.ports) else "任意端口",
        });
        const hit: ?u64 = if (i < hits.len) hits[i] else null;
        if (app.overviewRow(u, c.takeTop(row_h), u.fmt("{d}", .{i + 1}), what, action, color, detail, hit)) {
            app.page = .rules;
            app.selectRule(i);
        }
        if (c.h <= 0) return;
    }
    const rest: ?u64 = if (hits.len == n + 1) hits[n] else null;
    _ = app.overviewRow(u, c.takeTop(row_h), "·", "其余流量", "直连", p.direct, "没有规则命中", rest);

    _ = c.takeTop(u.px(22));
    u.text(c.takeTop(u.px(22)), "代理", .body_bold, p.ink, .left);
    _ = c.takeTop(u.px(8));
    u.hline(c.x, c.right(), c.y, p.soft);
    if (app.doc.proxies.items.len == 0) {
        _ = c.takeTop(u.px(10));
        u.text(c.takeTop(u.px(20)), "还没有代理。", .small, p.muted, .left);
        return;
    }
    const flows: []const State.Flow = if (app.state) |*st| st.value.flows else &.{};
    for (app.doc.proxies.items, 0..) |*px, i| {
        var buf: [16]u8 = undefined;
        const name = px.label(&buf);
        var load: u64 = 0;
        for (flows) |f| {
            if (f.end_ms == 0 and f.verdict == .proxy and std.mem.eql(u8, f.via, name)) load += 1;
        }
        const kind = switch (px.type) {
            .socks5 => "SOCKS5",
            .http => "HTTP",
            .chain => "代理链",
        };
        const where = switch (px.type) {
            .chain => blk: {
                const d = app.describe(u, px);
                break :blk if (std.mem.startsWith(u8, d, "链 · ")) d["链 · ".len..] else d;
            },
            else => u.fmt("{s}:{d}", .{ px.host, px.port }),
        };
        const udp = if (px.type == .socks5) "可走 UDP" else "仅 TCP";
        const row = c.takeTop(row_h);
        const hot = u.hovered(row);
        if (hot) {
            u.fill(row, p.hover);
            u.cursor = .hand;
        }
        u.hline(row.x, row.right(), row.bottom() - 1, p.faint);
        var rc = row.inset(0, u.px(5));
        var top = rc.takeTop(u.px(20));
        const load_text = if (app.state == null) "" else u.fmt("{d} 条", .{load});
        u.text(top.takeRight(u.measure(.mono, load_text) + u.px(2)), load_text, .mono, p.muted, .right);
        const name_w = @min(u.measure(.body_bold, name), top.w - u.px(80));
        u.text(top.takeLeft(name_w), name, .body_bold, p.ink, .left);
        _ = top.takeLeft(u.px(8));
        u.text(top, kind, .small, p.muted, .left);
        u.text(rc, u.fmt("{s} · {s}", .{ where, udp }), .mono, p.muted, .left);
        if (u.clicked(row)) {
            app.page = .proxies;
            app.selectProxy(i);
        }
        if (c.h <= 0) return;
    }
}

/// One line of the overview: number, what it matches, where it goes, then
/// the detail and how often it matched. Returns whether it was clicked.
fn overviewRow(app: *App, u: *Ui, row: Rect, n: []const u8, what: []const u8, action: []const u8, color: ui.Color, detail: []const u8, hits: ?u64) bool {
    const p = u.pal;
    const hot = u.hovered(row);
    if (hot) {
        u.fill(row, p.hover);
        u.cursor = .hand;
    }
    u.hline(row.x, row.right(), row.bottom() - 1, p.faint);
    var c = row.inset(0, u.px(5));
    var top = c.takeTop(u.px(20));
    u.text(top.takeLeft(u.px(22)), n, .mono, p.muted, .left);
    const act_w = @min(u.measure(.body, action), u.px(120));
    u.text(top.takeRight(act_w), action, .body, color, .right);
    _ = top.takeRight(u.px(10));
    u.text(top, what, .body, p.ink, .left);
    var bottom = c;
    _ = bottom.takeLeft(u.px(22));
    const hit_text = if (hits) |h| app.count(u, h) else "";
    u.text(bottom.takeRight(u.measure(.mono, hit_text) + u.px(2)), hit_text, .mono, p.muted, .right);
    _ = bottom.takeRight(u.px(10));
    u.text(bottom, detail, .mono, p.muted, .left);
    return u.clicked(row);
}

const Columns = struct {
    x: [8]i32,

    fn layout(u: *const Ui, w: i32) Columns {
        const fixed = [_]i32{ u.px(22), 0, 0, u.px(56), u.px(170), u.px(150), u.px(70) };
        var used: i32 = 0;
        for (fixed) |f| used += f;
        const free = @max(0, w - used);
        const widths = [_]i32{ fixed[0], @divTrunc(free * 2, 5), free - @divTrunc(free * 2, 5), fixed[3], fixed[4], fixed[5], fixed[6] };
        var c: Columns = .{ .x = undefined };
        c.x[0] = 0;
        for (widths, 0..) |cw, i| c.x[i + 1] = c.x[i] + cw;
        return c;
    }

    /// Column `i` of a row, with a gap on the right.
    fn cell(c: *const Columns, row: Rect, i: usize) Rect {
        const gap: i32 = if (i == 0 or i == 6) 0 else 12;
        return .{ .x = row.x + c.x[i], .y = row.y, .w = @max(0, c.x[i + 1] - c.x[i] - gap), .h = row.h };
    }
};

// ------------------------------------------------------------------ rules ---

fn rulesPage(app: *App, u: *Ui, area: Rect) void {
    const p = u.pal;
    var r = area;
    const panel = r.takeRight(u.px(380));
    var list = r.inset(side(u), 0);
    _ = list.takeTop(u.px(18));
    var intro = list.takeTop(u.px(20));
    const add_w = u.buttonWidth("添加规则");
    if (u.button(.{ .x = intro.right() - add_w, .y = intro.y - u.px(6), .w = add_w, .h = u.px(30) }, "添加规则", .outline)) app.addRule();
    intro.w -= add_w;
    u.text(intro, "每条连接从上往下比对，停在第一条命中的规则。", .small, p.muted, .left);
    _ = list.takeTop(u.px(16));
    u.hline(list.x, list.right(), list.y, p.soft);

    const hits: []const u64 = if (app.state) |*st| st.value.hits else &.{};
    var max_hits: u64 = 1;
    for (hits) |h| max_hits = @max(max_hits, h);

    const row_h = u.px(68);
    const n = app.doc.rules.items.len;
    const content_h = @as(i32, @intCast(n + 1)) * row_h;
    u.scroll(list, content_h, &app.rules_scroll);
    u.clip(list);
    var y = list.y - app.rules_scroll;
    var clicked: ?usize = null;
    for (app.doc.rules.items, 0..) |*rule, i| {
        const row: Rect = .{ .x = list.x, .y = y, .w = list.w, .h = row_h };
        y += row_h;
        if (row.bottom() < list.y or row.y > list.bottom()) continue;
        if (app.ruleRow(u, row, i, rule, if (i < hits.len) hits[i] else null, max_hits)) clicked = i;
    }
    // Traffic no rule matched.
    {
        const row: Rect = .{ .x = list.x, .y = y, .w = list.w, .h = row_h };
        var c = row.inset(0, u.px(12));
        u.text(c.takeLeft(u.px(64)), "··", .index, p.muted, .left);
        const act = c.takeRight(u.px(150));
        u.routeMark(act.x, act.y + u.px(10), .direct);
        u.text(.{ .x = act.x + u.px(16), .y = act.y, .w = act.w - u.px(16), .h = u.px(20) }, "直连", .body, p.direct, .left);
        u.text(c.takeTop(u.px(22)), "其余流量", .body_bold, p.muted, .left);
        u.text(c.takeTop(u.px(18)), "没有规则命中的连接", .small, p.muted, .left);
        if (hits.len == n + 1) app.hitBar(u, act, hits[n], max_hits, p.direct);
    }
    u.unclip();
    if (clicked) |i| app.selectRule(if (same(app.rule, i)) null else i);

    u.fill(panel, p.panel);
    u.vline(panel.x, panel.y, panel.bottom(), p.soft);
    if (app.rule) |i| {
        if (i < n) app.ruleEditor(u, panel.inset(u.px(24), u.px(18)), i) else app.rule = null;
    } else {
        var c = panel.inset(u.px(24), u.px(24));
        u.text(c.takeTop(u.px(26)), "编辑规则", .title, p.ink, .left);
        _ = c.takeTop(u.px(8));
        const lines = [_][]const u8{
            "点左边的一条规则来编辑它。",
            "规则按顺序比对：程序、目标主机、端口",
            "和协议都符合时，连接按它的动作处理。",
            "没填的条件匹配一切。",
        };
        for (lines) |l| u.text(c.takeTop(u.px(20)), l, .small, p.muted, .left);
    }
}

/// One rule in the chain. Returns whether it was clicked.
fn ruleRow(app: *App, u: *Ui, row: Rect, i: usize, rule: *const Doc.Rule, hits: ?u64, max_hits: u64) bool {
    const p = u.pal;
    const selected = same(app.rule, i);
    const hot = u.hovered(row);
    if (selected) u.fill(row, p.hover) else if (hot) u.fill(row, p.hover);
    if (hot) u.cursor = .hand;
    if (selected) u.fill(.{ .x = row.x - u.px(14), .y = row.y, .w = u.px(3), .h = row.h }, p.proxy);
    u.hline(row.x, row.right(), row.bottom() - 1, p.faint);

    var c = row.inset(0, u.px(12));
    const ink = if (rule.enabled) p.ink else p.muted;
    u.text(c.takeLeft(u.px(64)), u.fmt("{d:0>2}", .{i + 1}), .index, if (selected) p.proxy else ink, .left);

    const act = c.takeRight(u.px(150));
    _ = c.takeRight(u.px(16));
    const color = switch (rule.action) {
        .proxy => p.proxy,
        .direct => p.direct,
        .block => p.block,
    };
    u.routeMark(act.x, act.y + u.px(10), switch (rule.action) {
        .proxy => .proxy,
        .direct => .direct,
        .block => .block,
    });
    var name_buf: [16]u8 = undefined;
    const action = switch (rule.action) {
        .proxy => if (app.doc.target(rule)) |t| u.fmt("→ {s}", .{t.label(&name_buf)}) else "→ （没有代理）",
        .direct => "直连",
        .block => "× 阻断",
    };
    const at: Rect = .{ .x = act.x + u.px(16), .y = act.y, .w = act.w - u.px(16), .h = u.px(20) };
    if (rule.enabled) u.text(at, action, .body, color, .left) else u.text(at, "已停用", .body, p.muted, .left);
    if (hits) |h| app.hitBar(u, act, h, max_hits, color);

    const who = if (rule.processes.len > 0) app.join(u, rule.processes) else "任何程序";
    if (rule.enabled) u.text(c.takeTop(u.px(22)), who, .mono_bold, ink, .left) else u.struck(c.takeTop(u.px(22)), who, .mono_bold, ink, .left);
    const where = u.fmt("{s} · {s} · {s}{s}", .{
        if (rule.hosts.len > 0) app.join(u, rule.hosts) else "任意主机",
        if (rule.ports.len > 0) app.join(u, rule.ports) else "任意端口",
        switch (rule.protocol) {
            .tcp => "tcp",
            .udp => "udp",
            .both => "tcp + udp",
        },
        if (rule.localhost) " · 含本机地址" else "",
    });
    u.text(c.takeTop(u.px(18)), where, .small, p.muted, .left);
    return u.clicked(row);
}

/// How often a rule matched: a bar under its action, and the count.
fn hitBar(app: *App, u: *Ui, act: Rect, hits: u64, max_hits: u64, color: ui.Color) void {
    const p = u.pal;
    const y = act.y + u.px(28);
    const w = @max(0, act.w - u.px(56));
    u.fill(.{ .x = act.x, .y = y, .w = w, .h = u.px(3) }, p.faint);
    const filled: i32 = @intCast(@divTrunc(@as(u64, @intCast(w)) * hits, max_hits));
    if (filled > 0) u.fill(.{ .x = act.x, .y = y, .w = filled, .h = u.px(3) }, color);
    u.text(.{ .x = act.right() - u.px(52), .y = y - u.px(7), .w = u.px(52), .h = u.px(16) }, app.count(u, hits), .mono, p.muted, .right);
}

fn ruleEditor(app: *App, u: *Ui, area: Rect, i: usize) void {
    const p = u.pal;
    const rule = &app.doc.rules.items[i];
    const a = app.doc.allocator();
    var c = area;

    var title = c.takeTop(u.px(30));
    const close = title.takeRight(u.px(28));
    if (u.button(close, "×", .quiet)) {
        app.rule = null;
        return;
    }
    u.text(title, u.fmt("规则 {d:0>2}", .{i + 1}), .title, p.ink, .left);
    _ = c.takeTop(u.px(6));
    if (u.checkbox(c.takeTop(u.px(24)), "启用这条规则", &rule.enabled)) app.modified = true;
    _ = c.takeTop(u.px(10));

    label(u, &c, "程序");
    var prow = c.takeTop(u.px(32));
    const browse_w = u.buttonWidth("浏览…");
    const browse = prow.takeRight(browse_w);
    _ = prow.takeRight(u.px(8));
    if (app.field(u, "rule.processes", prow, &app.rule_processes, .{ .placeholder = "如 chrome.exe", .mono = true }))
        rule.processes = Doc.splitList(a, app.rule_processes.slice()) catch rule.processes;
    if (u.button(browse, "浏览…", .outline)) app.pending = .{ .pick_program = i };
    hint(u, &c, "文件名，或带路径的通配符；逗号分隔。留空表示任何程序。");

    label(u, &c, "目标主机");
    if (app.field(u, "rule.hosts", c.takeTop(u.px(32)), &app.rule_hosts, .{ .placeholder = "如 *.example.com, 10.0.0.0/8", .mono = true }))
        rule.hosts = Doc.splitList(a, app.rule_hosts.slice()) catch rule.hosts;
    hint(u, &c, "域名、地址或网段。留空表示任意主机。");

    label(u, &c, "端口");
    if (app.field(u, "rule.ports", c.takeTop(u.px(32)), &app.rule_ports, .{ .placeholder = "如 443, 8000-8999", .mono = true }))
        rule.ports = Doc.splitList(a, app.rule_ports.slice()) catch rule.ports;
    _ = c.takeTop(u.px(12));

    label(u, &c, "协议");
    const protos = [_][]const u8{ "TCP + UDP", "TCP", "UDP" };
    const proto_index: usize = switch (rule.protocol) {
        .both => 0,
        .tcp => 1,
        .udp => 2,
    };
    if (u.segmented(c.takeTop(u.px(30)), &protos, proto_index)) |k| {
        rule.protocol = switch (k) {
            1 => .tcp,
            2 => .udp,
            else => .both,
        };
        app.modified = true;
    }
    _ = c.takeTop(u.px(12));

    label(u, &c, "动作");
    const actions = [_][]const u8{ "走代理", "直连", "阻断" };
    if (u.segmented(c.takeTop(u.px(30)), &actions, @backingInt(rule.action))) |k| {
        rule.action = @fromBackingInt(@intCast(k));
        app.modified = true;
    }
    _ = c.takeTop(u.px(12));

    if (rule.action == .proxy) {
        label(u, &c, "经由");
        var names: [7][]const u8 = undefined;
        var ids: [7]?u32 = undefined;
        names[0] = "默认代理";
        ids[0] = null;
        var n: usize = 1;
        var current: usize = 0;
        for (app.doc.proxies.items) |*px| {
            if (n == names.len) break;
            var buf: [16]u8 = undefined;
            names[n] = u.fmt("{s}", .{px.label(&buf)});
            ids[n] = px.id;
            if (rule.proxy) |rp| if (rp == px.id) {
                current = n;
            };
            n += 1;
        }
        if (u.segmented(c.takeTop(u.px(30)), names[0..n], current)) |k| {
            rule.proxy = ids[k];
            app.modified = true;
        }
        if (app.doc.proxies.items.len == 0) hint(u, &c, "还没有代理。到“代理”页添加一个。") else _ = c.takeTop(u.px(12));
    }

    if (u.checkbox(c.takeTop(u.px(24)), "也用于本机地址（localhost）", &rule.localhost)) app.modified = true;
    _ = c.takeTop(u.px(18));

    var buttons = c.takeTop(u.px(30));
    const up_w = u.buttonWidth("上移");
    if (u.button(buttons.takeLeft(up_w), "上移", .outline) and i > 0) {
        app.doc.moveRule(i, true);
        app.rule = i - 1;
        app.modified = true;
    }
    _ = buttons.takeLeft(u.px(8));
    if (u.button(buttons.takeLeft(u.buttonWidth("下移")), "下移", .outline) and i + 1 < app.doc.rules.items.len) {
        app.doc.moveRule(i, false);
        app.rule = i + 1;
        app.modified = true;
    }
    if (u.button(buttons.takeRight(u.buttonWidth("删除")), "删除", .danger)) {
        app.doc.removeRule(i);
        app.rule = null;
        app.modified = true;
    }
}

fn label(u: *Ui, c: *Rect, s: []const u8) void {
    u.text(c.takeTop(u.px(20)), s, .small, u.pal.muted, .left);
    _ = c.takeTop(u.px(4));
}

fn hint(u: *Ui, c: *Rect, s: []const u8) void {
    _ = c.takeTop(u.px(4));
    u.text(c.takeTop(u.px(18)), s, .small, u.pal.muted, .left);
    _ = c.takeTop(u.px(10));
}

/// A text field that marks the configuration changed when edited.
fn field(app: *App, u: *Ui, name: []const u8, r: Rect, t: *TextBuf, style: Ui.FieldStyle) bool {
    const changed = u.field(Ui.id(name, 0), r, t, style);
    if (changed and !std.mem.eql(u8, name, "filter")) app.modified = true;
    return changed;
}

// ---------------------------------------------------------------- proxies ---

fn proxiesPage(app: *App, u: *Ui, area: Rect) void {
    const p = u.pal;
    var r = area;
    const panel = r.takeRight(u.px(380));
    var list = r.inset(side(u), 0);
    _ = list.takeTop(u.px(18));
    var intro = list.takeTop(u.px(20));
    const add_w = u.buttonWidth("添加代理");
    if (u.button(.{ .x = intro.right() - add_w, .y = intro.y - u.px(6), .w = add_w, .h = u.px(30) }, "添加代理", .outline)) app.addProxy();
    intro.w -= add_w;
    u.text(intro, "规则把流量交给这里的代理。没指定代理的规则用默认代理。", .small, p.muted, .left);
    _ = list.takeTop(u.px(16));
    u.hline(list.x, list.right(), list.y, p.soft);

    const row_h = u.px(60);
    const n = app.doc.proxies.items.len;
    if (n == 0) {
        _ = list.takeTop(u.px(16));
        u.text(list.takeTop(u.px(22)), "还没有代理。添加一个 SOCKS5 或 HTTP 代理，规则才能把流量送过去。", .body, p.muted, .left);
    }
    u.scroll(list, @as(i32, @intCast(n)) * row_h, &app.proxies_scroll);
    u.clip(list);
    var y = list.y - app.proxies_scroll;
    var clicked: ?usize = null;
    const default = app.doc.defaultProxy();
    for (app.doc.proxies.items, 0..) |*px, i| {
        const row: Rect = .{ .x = list.x, .y = y, .w = list.w, .h = row_h };
        y += row_h;
        if (row.bottom() < list.y or row.y > list.bottom()) continue;
        const selected = same(app.proxy, i);
        const hot = u.hovered(row);
        if (selected or hot) u.fill(row, p.hover);
        if (hot) u.cursor = .hand;
        if (selected) u.fill(.{ .x = row.x - u.px(14), .y = row.y, .w = u.px(3), .h = row.h }, p.proxy);
        u.hline(row.x, row.right(), row.bottom() - 1, p.faint);
        var c = row.inset(0, u.px(11));
        u.text(c.takeLeft(u.px(64)), u.fmt("#{d}", .{px.id}), .index, if (selected) p.proxy else p.ink, .left);
        const used = app.doc.uses(px.id);
        const right = c.takeRight(u.px(150));
        u.text(.{ .x = right.x, .y = right.y, .w = right.w, .h = u.px(20) }, if (used.rules > 0) u.fmt("{d} 条规则", .{used.rules}) else if (used.chains > 0) u.fmt("在 {d} 条代理链中", .{used.chains}) else "未被使用", .small, p.muted, .right);
        if (default != null and default.? == px) u.text(.{ .x = right.x, .y = right.y + u.px(20), .w = right.w, .h = u.px(18) }, "默认代理", .small, p.proxy, .right);
        var buf: [16]u8 = undefined;
        u.text(c.takeTop(u.px(22)), px.label(&buf), .body_bold, p.ink, .left);
        u.text(c.takeTop(u.px(18)), app.describe(u, px), .mono, p.muted, .left);
        if (u.clicked(row)) clicked = i;
    }
    u.unclip();
    if (clicked) |i| app.selectProxy(if (same(app.proxy, i)) null else i);

    u.fill(panel, p.panel);
    u.vline(panel.x, panel.y, panel.bottom(), p.soft);
    if (app.proxy) |i| {
        if (i < n) app.proxyEditor(u, panel.inset(u.px(24), u.px(18)), i) else app.proxy = null;
    } else {
        var c = panel.inset(u.px(24), u.px(24));
        u.text(c.takeTop(u.px(26)), "编辑代理", .title, p.ink, .left);
        _ = c.takeTop(u.px(8));
        u.text(c.takeTop(u.px(20)), "点左边的一个代理来编辑它。", .small, p.muted, .left);
        u.text(c.takeTop(u.px(20)), "只有单个 SOCKS5 代理能转发 UDP。", .small, p.muted, .left);
    }
}

fn describe(app: *App, u: *Ui, px: *const Doc.Proxy) []const u8 {
    switch (px.type) {
        .chain => {
            var out: std.ArrayList(u8) = .empty;
            out.appendSlice(u.arena(), "链 · ") catch return "链";
            for (px.hops, 0..) |h, j| {
                if (j > 0) out.appendSlice(u.arena(), " → ") catch break;
                var buf: [16]u8 = undefined;
                const name = if (app.doc.proxyById(h)) |hp| hp.label(&buf) else u.fmt("#{d}?", .{h});
                out.appendSlice(u.arena(), u.fmt("{s}", .{name})) catch break;
            }
            return out.items;
        },
        .socks5 => return u.fmt("SOCKS5 · {s}:{d}", .{ px.host, px.port }),
        .http => return u.fmt("HTTP · {s}:{d}", .{ px.host, px.port }),
    }
}

fn proxyEditor(app: *App, u: *Ui, area: Rect, i: usize) void {
    const p = u.pal;
    const px = &app.doc.proxies.items[i];
    const a = app.doc.allocator();
    var c = area;

    var title = c.takeTop(u.px(30));
    if (u.button(title.takeRight(u.px(28)), "×", .quiet)) {
        app.proxy = null;
        return;
    }
    u.text(title, u.fmt("代理 #{d}", .{px.id}), .title, p.ink, .left);
    _ = c.takeTop(u.px(10));

    label(u, &c, "名称");
    if (app.field(u, "proxy.name", c.takeTop(u.px(32)), &app.proxy_name, .{ .placeholder = "如 office" }))
        px.name = a.dupe(u8, std.mem.trim(u8, app.proxy_name.slice(), " ")) catch px.name;
    _ = c.takeTop(u.px(12));

    label(u, &c, "类型");
    const kinds = [_][]const u8{ "SOCKS5", "HTTP", "代理链" };
    if (u.segmented(c.takeTop(u.px(30)), &kinds, @backingInt(px.type))) |k| {
        px.type = @fromBackingInt(@intCast(k));
        app.modified = true;
    }
    _ = c.takeTop(u.px(12));

    if (px.type == .chain) {
        label(u, &c, "依次经过");
        if (app.field(u, "proxy.hops", c.takeTop(u.px(32)), &app.proxy_hops, .{ .placeholder = "代理编号，如 2, 1", .mono = true })) {
            const items = Doc.splitList(a, app.proxy_hops.slice()) catch &.{};
            var hops: std.ArrayList(u32) = .empty;
            for (items) |item| {
                const h = std.fmt.parseInt(u32, std.mem.trimStart(u8, item, "#"), 10) catch continue;
                hops.append(a, h) catch break;
            }
            px.hops = hops.items;
        }
        hint(u, &c, "2 到 6 个代理的编号，先经过第一个。");
    } else {
        label(u, &c, "地址和端口");
        var row = c.takeTop(u.px(32));
        const port_r = row.takeRight(u.px(90));
        _ = row.takeRight(u.px(8));
        if (app.field(u, "proxy.host", row, &app.proxy_host, .{ .placeholder = "127.0.0.1", .mono = true }))
            px.host = a.dupe(u8, std.mem.trim(u8, app.proxy_host.slice(), " ")) catch px.host;
        if (app.field(u, "proxy.port", port_r, &app.proxy_port, .{ .placeholder = "1080", .mono = true }))
            px.port = std.fmt.parseInt(u16, std.mem.trim(u8, app.proxy_port.slice(), " "), 10) catch 0;
        _ = c.takeTop(u.px(12));

        label(u, &c, "用户名和密码（可选）");
        var cred = c.takeTop(u.px(32));
        const half = @divTrunc(cred.w - u.px(8), 2);
        const user_r = cred.takeLeft(half);
        _ = cred.takeLeft(u.px(8));
        const user_changed = app.field(u, "proxy.user", user_r, &app.proxy_user, .{ .placeholder = "用户名" });
        const pass_changed = app.field(u, "proxy.pass", cred, &app.proxy_pass, .{ .placeholder = "密码", .secret = true });
        if (user_changed or pass_changed) {
            const user = app.proxy_user.slice();
            px.username = if (user.len > 0) (a.dupe(u8, user) catch px.username) else null;
            px.password = if (user.len > 0) (a.dupe(u8, app.proxy_pass.slice()) catch px.password) else null;
        }
        hint(u, &c, "密码以明文保存在配置文件里。");

        if (u.checkbox(c.takeTop(u.px(24)), "把域名交给代理解析", &px.send_domain)) app.modified = true;
        _ = c.takeTop(u.px(18));
    }

    var buttons = c.takeTop(u.px(30));
    const default = app.doc.defaultProxy();
    if (default == null or default.? != px) {
        if (u.button(buttons.takeLeft(u.buttonWidth("设为默认")), "设为默认", .outline)) {
            app.doc.default_proxy = px.id;
            app.modified = true;
        }
    } else u.text(buttons.takeLeft(u.px(120)), "这是默认代理", .small, p.proxy, .left);
    if (u.button(buttons.takeRight(u.buttonWidth("删除")), "删除", .danger)) {
        const used = app.doc.uses(px.id);
        if (app.doc.removeProxy(px.id)) {
            app.proxy = null;
            app.modified = true;
        } else app.say(.err, "这个代理还在用：{d} 条规则、{d} 个代理链。先改掉它们再删除。", .{ used.rules, used.chains });
    }
}

// --------------------------------------------------------------- settings ---

fn settingsPage(app: *App, u: *Ui, area: Rect) void {
    const p = u.pal;
    var r = area.inset(side(u), 0);
    _ = r.takeTop(u.px(10));

    {
        var row = settingRow(u, &r, "外观");
        const themes = [_][]const u8{ "跟随系统", "浅色", "深色" };
        if (u.segmented(row.takeTop(u.px(30)), &themes, @backingInt(app.theme))) |k| {
            app.theme = @fromBackingInt(@intCast(k));
            app.savePrefs();
        }
    }
    {
        var row = settingRow(u, &r, "规则");
        if (u.checkbox(row.takeTop(u.px(24)), "启用规则（关掉后所有流量直连）", &app.doc.enabled)) app.modified = true;
    }
    {
        var row = settingRow(u, &r, "UDP 走不了代理时");
        const opts = [_][]const u8{ "阻断", "直连" };
        if (u.segmented(row.takeTop(u.px(30)), &opts, @backingInt(app.doc.udp_fallback))) |k| {
            app.doc.udp_fallback = @fromBackingInt(@intCast(k));
            app.modified = true;
        }
        u.text(row.takeTop(u.px(26)), "只有单个 SOCKS5 代理能转发 UDP；发给 HTTP 代理或代理链的 UDP 按这里处理。", .small, p.muted, .left);
    }
    {
        var row = settingRow(u, &r, "中继端口");
        var port_r = row.takeTop(u.px(32));
        port_r.w = @min(port_r.w, u.px(120));
        if (app.field(u, "relay.port", port_r, &app.relay_port, .{ .mono = true })) {
            if (std.fmt.parseInt(u16, std.mem.trim(u8, app.relay_port.slice(), " "), 10)) |port| app.doc.relay.tcp_port = port else |_| {}
        }
        u.text(row.takeTop(u.px(26)), "zigproxy 在这个本机端口接收拦下的连接。改动在下次启动时生效。", .small, p.muted, .left);
    }
    {
        var row = settingRow(u, &r, "配置文件");
        u.text(row.takeTop(u.px(24)), app.paths.config, .mono, p.ink, .left);
    }
    if (app.state) |*st| {
        var row = settingRow(u, &r, "zigproxy");
        u.text(row.takeTop(u.px(24)), u.fmt("{s} · {s} · {s}", .{ st.value.version, st.value.platform, st.value.redirect }), .mono, p.ink, .left);
    }
}

/// A setting: its name on the left, the returned area on the right.
fn settingRow(u: *Ui, r: *Rect, name: []const u8) Rect {
    var row = r.takeTop(u.px(76));
    u.hline(row.x, row.right(), row.bottom() - 1, u.pal.faint);
    row = row.inset(0, u.px(16));
    var key = row.takeLeft(u.px(200));
    u.text(key.takeTop(u.px(30)), name, .body_bold, u.pal.ink, .left);
    return row;
}

// ------------------------------------------------------------------ words ---

fn join(app: *App, u: *Ui, items: []const []const u8) []const u8 {
    _ = app;
    return std.mem.join(u.arena(), ", ", items) catch "";
}

/// A count with thousands separated: 1,906.
fn count(app: *App, u: *Ui, n: u64) []const u8 {
    _ = app;
    var digits: [24]u8 = undefined;
    const s = std.fmt.bufPrint(&digits, "{d}", .{n}) catch return "?";
    const out = u.arena().alloc(u8, s.len + (s.len - 1) / 3) catch return "?";
    var j: usize = out.len;
    var k: usize = 0;
    var i: usize = s.len;
    while (i > 0) {
        i -= 1;
        if (k > 0 and k % 3 == 0) {
            j -= 1;
            out[j] = ',';
        }
        j -= 1;
        out[j] = s[i];
        k += 1;
    }
    return out;
}

fn bytes(app: *App, u: *Ui, n: u64) []const u8 {
    _ = app;
    const f: f64 = @floatFromInt(n);
    if (n < 1024) return u.fmt("{d} B", .{n});
    if (n < 1024 * 1024) return u.fmt("{d:.1} KB", .{f / 1024});
    if (n < 1024 * 1024 * 1024) return u.fmt("{d:.1} MB", .{f / (1024 * 1024)});
    return u.fmt("{d:.2} GB", .{f / (1024 * 1024 * 1024)});
}

fn duration(app: *App, u: *Ui, ms: i64) []const u8 {
    _ = app;
    const s: u64 = @intCast(@max(0, @divTrunc(ms, 1000)));
    if (s < 60) return u.fmt("{d}s", .{s});
    if (s < 3600) return u.fmt("{d}m {d:0>2}s", .{ s / 60, s % 60 });
    return u.fmt("{d}:{d:0>2}:{d:0>2}", .{ s / 3600, s / 60 % 60, s % 60 });
}
