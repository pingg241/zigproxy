//! The Linux backend: one X11 window (XWayland on Wayland desktops),
//! drawn with cairo and pango, fed with mouse, keyboard and input-method
//! text through XIM. zigproxy itself is started through pkexec, so the
//! desktop's polkit agent asks for administrator rights once per start and
//! this program never holds them. Dialogs (choosing a program, closing while
//! zigproxy runs) go through zenity or kdialog when either is installed.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const ui = @import("ui.zig");
const App = @import("App.zig");
const desktop_options = @import("desktop_options");
const fonts = @import("fonts.zig");

// ------------------------------------------------------------ the API used ---

const Display = opaque {};
const Visual = opaque {};
const XID = c_ulong;
const Window = XID;
const Atom = c_ulong;
const Time = c_ulong;
const KeySym = c_ulong;
const Bool = c_int;

/// The fields every event starts with.
const AnyEvent = extern struct { type: c_int, serial: c_ulong, send_event: Bool, display: ?*Display, window: Window };
const KeyEvent = extern struct {
    type: c_int,
    serial: c_ulong,
    send_event: Bool,
    display: ?*Display,
    window: Window,
    root: Window,
    subwindow: Window,
    time: Time,
    x: c_int,
    y: c_int,
    x_root: c_int,
    y_root: c_int,
    state: c_uint,
    keycode: c_uint,
    same_screen: Bool,
};
/// Button and motion events share the key event's layout up to `state`.
const PointerEvent = extern struct {
    type: c_int,
    serial: c_ulong,
    send_event: Bool,
    display: ?*Display,
    window: Window,
    root: Window,
    subwindow: Window,
    time: Time,
    x: c_int,
    y: c_int,
    x_root: c_int,
    y_root: c_int,
    state: c_uint,
    button: c_uint,
    same_screen: Bool,
};
const ConfigureEvent = extern struct {
    type: c_int,
    serial: c_ulong,
    send_event: Bool,
    display: ?*Display,
    event: Window,
    window: Window,
    x: c_int,
    y: c_int,
    width: c_int,
    height: c_int,
    border_width: c_int,
    above: Window,
    override_redirect: Bool,
};
const ClientMessageEvent = extern struct {
    type: c_int,
    serial: c_ulong,
    send_event: Bool,
    display: ?*Display,
    window: Window,
    message_type: Atom,
    format: c_int,
    data: [5]c_long,
};
const SelectionEvent = extern struct {
    type: c_int,
    serial: c_ulong,
    send_event: Bool,
    display: ?*Display,
    requestor: Window,
    selection: Atom,
    target: Atom,
    property: Atom,
    time: Time,
};
const XEvent = extern union {
    type: c_int,
    any: AnyEvent,
    key: KeyEvent,
    pointer: PointerEvent,
    configure: ConfigureEvent,
    client: ClientMessageEvent,
    selection: SelectionEvent,
    pad: [24]c_long,
};
const SizeHints = extern struct {
    flags: c_long = 0,
    x: c_int = 0,
    y: c_int = 0,
    width: c_int = 0,
    height: c_int = 0,
    min_width: c_int = 0,
    min_height: c_int = 0,
    max_width: c_int = 0,
    max_height: c_int = 0,
    width_inc: c_int = 0,
    height_inc: c_int = 0,
    min_aspect_x: c_int = 0,
    min_aspect_y: c_int = 0,
    max_aspect_x: c_int = 0,
    max_aspect_y: c_int = 0,
    base_width: c_int = 0,
    base_height: c_int = 0,
    win_gravity: c_int = 0,
};
const ClassHint = extern struct { res_name: [*:0]const u8, res_class: [*:0]const u8 };
const XPoint = extern struct { x: c_short, y: c_short };

const KeyPress = 2;
const ButtonPress = 4;
const MotionNotify = 6;
const LeaveNotify = 8;
const FocusIn = 9;
const FocusOut = 10;
const Expose = 12;
const ConfigureNotify = 22;
const SelectionNotify = 31;
const ClientMessage = 33;

const KeyPressMask = 1 << 0;
const ButtonPressMask = 1 << 2;
const LeaveWindowMask = 1 << 5;
const PointerMotionMask = 1 << 6;
const ExposureMask = 1 << 15;
const StructureNotifyMask = 1 << 17;
const FocusChangeMask = 1 << 21;
const ControlMask = 1 << 2;
const PMinSize = 1 << 4;
const XLookupChars = 2;
const XLookupBoth = 4;
const XIMPreeditPosition = 0x0004;
const XIMPreeditNothing = 0x0008;
const XIMStatusNothing = 0x0400;

extern fn XInitThreads() c_int;
extern fn XOpenDisplay(name: ?[*:0]const u8) ?*Display;
extern fn XCloseDisplay(d: *Display) c_int;
extern fn XDefaultScreen(d: *Display) c_int;
extern fn XRootWindow(d: *Display, screen: c_int) Window;
extern fn XDefaultVisual(d: *Display, screen: c_int) *Visual;
extern fn XWhitePixel(d: *Display, screen: c_int) c_ulong;
extern fn XCreateSimpleWindow(d: *Display, parent: Window, x: c_int, y: c_int, w: c_uint, h: c_uint, border_width: c_uint, border: c_ulong, background: c_ulong) Window;
extern fn XDestroyWindow(d: *Display, w: Window) c_int;
extern fn XSelectInput(d: *Display, w: Window, mask: c_long) c_int;
extern fn XInternAtom(d: *Display, name: [*:0]const u8, only_if_exists: Bool) Atom;
extern fn XSetWMProtocols(d: *Display, w: Window, protocols: [*]Atom, count: c_int) c_int;
extern fn XStoreName(d: *Display, w: Window, name: [*:0]const u8) c_int;
extern fn XChangeProperty(d: *Display, w: Window, property: Atom, kind: Atom, format: c_int, mode: c_int, data: [*]const u8, n: c_int) c_int;
extern fn XSetWMNormalHints(d: *Display, w: Window, hints: *SizeHints) void;
extern fn XSetClassHint(d: *Display, w: Window, hint: *ClassHint) c_int;
extern fn XMapWindow(d: *Display, w: Window) c_int;
extern fn XFlush(d: *Display) c_int;
extern fn XPending(d: *Display) c_int;
extern fn XNextEvent(d: *Display, ev: *XEvent) c_int;
extern fn XConnectionNumber(d: *Display) c_int;
extern fn XCreateFontCursor(d: *Display, shape: c_uint) XID;
extern fn XDefineCursor(d: *Display, w: Window, cursor: XID) c_int;
extern fn XResourceManagerString(d: *Display) ?[*:0]const u8;
extern fn XConvertSelection(d: *Display, selection: Atom, target: Atom, property: Atom, requestor: Window, time: Time) c_int;
extern fn XGetWindowProperty(d: *Display, w: Window, property: Atom, offset: c_long, length: c_long, delete: Bool, req_type: Atom, actual_type: *Atom, actual_format: *c_int, n: *c_ulong, after: *c_ulong, data: *?[*]u8) c_int;
extern fn XFree(p: *anyopaque) c_int;
extern fn XLookupString(ev: *KeyEvent, buf: [*]u8, len: c_int, sym: *KeySym, status: ?*anyopaque) c_int;
extern fn XSetLocaleModifiers(mods: [*:0]const u8) ?[*:0]const u8;
extern fn XOpenIM(d: *Display, db: ?*anyopaque, name: ?[*:0]const u8, class: ?[*:0]const u8) ?*anyopaque;
extern fn XCloseIM(im: *anyopaque) c_int;
extern fn XCreateIC(im: *anyopaque, ...) ?*anyopaque;
extern fn XDestroyIC(ic: *anyopaque) void;
extern fn XSetICFocus(ic: *anyopaque) void;
extern fn XUnsetICFocus(ic: *anyopaque) void;
extern fn XSetICValues(ic: *anyopaque, ...) ?[*:0]const u8;
extern fn XVaCreateNestedList(unused: c_int, ...) ?*anyopaque;
extern fn XFilterEvent(ev: *XEvent, w: Window) Bool;
extern fn Xutf8LookupString(ic: *anyopaque, ev: *KeyEvent, buf: [*]u8, len: c_int, sym: *KeySym, status: *c_int) c_int;

const Surface = opaque {};
const Cairo = opaque {};
extern fn cairo_xlib_surface_create(d: *Display, drawable: XID, visual: *Visual, w: c_int, h: c_int) ?*Surface;
extern fn cairo_xlib_surface_set_size(s: *Surface, w: c_int, h: c_int) void;
extern fn cairo_image_surface_create(format: c_int, w: c_int, h: c_int) ?*Surface;
extern fn cairo_surface_destroy(s: *Surface) void;
extern fn cairo_surface_flush(s: *Surface) void;
extern fn cairo_create(s: *Surface) ?*Cairo;
extern fn cairo_destroy(cr: *Cairo) void;
extern fn cairo_set_source_rgb(cr: *Cairo, r: f64, g: f64, b: f64) void;
extern fn cairo_rectangle(cr: *Cairo, x: f64, y: f64, w: f64, h: f64) void;
extern fn cairo_fill(cr: *Cairo) void;
extern fn cairo_move_to(cr: *Cairo, x: f64, y: f64) void;
extern fn cairo_line_to(cr: *Cairo, x: f64, y: f64) void;
extern fn cairo_set_line_width(cr: *Cairo, w: f64) void;
extern fn cairo_stroke(cr: *Cairo) void;
extern fn cairo_clip(cr: *Cairo) void;
extern fn cairo_reset_clip(cr: *Cairo) void;
extern fn cairo_push_group(cr: *Cairo) void;
extern fn cairo_pop_group_to_source(cr: *Cairo) void;
extern fn cairo_paint(cr: *Cairo) void;

const Layout = opaque {};
const FontDesc = opaque {};
const PANGO_SCALE = 1024;
const PANGO_ELLIPSIZE_NONE = 0;
const PANGO_ELLIPSIZE_END = 3;
extern fn pango_cairo_create_layout(cr: *Cairo) ?*Layout;
extern fn pango_cairo_show_layout(cr: *Cairo, layout: *Layout) void;
extern fn pango_layout_set_text(l: *Layout, text: [*]const u8, len: c_int) void;
extern fn pango_layout_set_font_description(l: *Layout, desc: ?*const FontDesc) void;
extern fn pango_layout_set_width(l: *Layout, width: c_int) void;
extern fn pango_layout_set_ellipsize(l: *Layout, mode: c_int) void;
extern fn pango_layout_set_alignment(l: *Layout, alignment: c_int) void;
extern fn pango_layout_set_single_paragraph_mode(l: *Layout, on: c_int) void;
extern fn pango_layout_get_pixel_size(l: *Layout, w: *c_int, h: *c_int) void;
extern fn pango_font_description_new() ?*FontDesc;
extern fn pango_font_description_set_family(d: *FontDesc, family: [*:0]const u8) void;
extern fn pango_layout_get_baseline(l: *Layout) c_int;
extern fn FcConfigAppFontAddFile(config: ?*anyopaque, file: [*:0]const u8) c_int;
extern fn pango_font_description_set_absolute_size(d: *FontDesc, size: f64) void;
extern fn pango_font_description_set_weight(d: *FontDesc, weight: c_int) void;
extern fn pango_font_description_free(d: *FontDesc) void;
extern fn g_object_unref(o: *anyopaque) void;

/// The C library, for starting programs and the files they use.
const libc = struct {
    const pid_t = c_int;
    const PollFd = extern struct { fd: c_int, events: c_short, revents: c_short };
    /// Big enough for glibc's and musl's posix_spawn_file_actions_t.
    const FileActions = extern struct { opaque_data: [160]u8 align(16) = undefined };

    extern "c" fn getenv(name: [*:0]const u8) ?[*:0]const u8;
    extern "c" fn setlocale(category: c_int, locale: ?[*:0]const u8) ?[*:0]const u8;
    extern "c" fn mkdir(path: [*:0]const u8, mode: c_uint) c_int;
    extern "c" fn chmod(path: [*:0]const u8, mode: c_uint) c_int;
    extern "c" fn access(path: [*:0]const u8, mode: c_int) c_int;
    extern "c" fn readlink(path: [*:0]const u8, buf: [*]u8, len: usize) isize;
    extern "c" fn poll(fds: [*]PollFd, n: c_ulong, timeout: c_int) c_int;
    extern "c" fn waitpid(pid: pid_t, status: ?*c_int, options: c_int) pid_t;
    extern "c" fn posix_spawnp(pid: *pid_t, file: [*:0]const u8, actions: ?*const FileActions, attr: ?*const anyopaque, argv: [*:null]const ?[*:0]const u8, envp: [*:null]const ?[*:0]const u8) c_int;
    extern "c" fn posix_spawn_file_actions_init(a: *FileActions) c_int;
    extern "c" fn posix_spawn_file_actions_destroy(a: *FileActions) c_int;
    extern "c" fn posix_spawn_file_actions_addopen(a: *FileActions, fd: c_int, path: [*:0]const u8, flags: c_int, mode: c_uint) c_int;
    extern "c" fn posix_spawn_file_actions_adddup2(a: *FileActions, fd: c_int, new_fd: c_int) c_int;
    extern "c" var environ: [*:null]const ?[*:0]const u8;

    const LC_ALL = 6;
    const X_OK = 1;
    const WNOHANG = 1;
    const O_RDONLY = 0;
    const O_WRONLY = 1;
    const O_CREAT = 0o100;
    const O_TRUNC = 0o1000;
    const POLLIN = 1;
};

// ------------------------------------------------------------- pure parts ---

/// The display's resolution from the X resources ("Xft.dpi: 144"), which
/// desktops set for scaled screens. 96 when unset.
fn resourceDpi(resources: []const u8) f32 {
    var lines = std.mem.splitScalar(u8, resources, '\n');
    while (lines.next()) |line| {
        const rest = if (std.mem.startsWith(u8, line, "Xft.dpi:")) line["Xft.dpi:".len..] else continue;
        const v = std.fmt.parseFloat(f32, std.mem.trim(u8, rest, " \t")) catch continue;
        if (v >= 48 and v <= 480) return v;
    }
    return 96;
}

fn keyFor(sym: KeySym, ctrl: bool) ?ui.Key {
    return switch (sym) {
        0xff08 => .backspace,
        0xffff, 0xff9f => .delete,
        0xff51, 0xff96 => .left,
        0xff53, 0xff98 => .right,
        0xff50, 0xff95 => .home,
        0xff57, 0xff9c => .end,
        0xff0d, 0xff8d => .enter,
        0xff1b => .escape,
        0xff09, 0xfe20 => .tab,
        'a', 'A' => if (ctrl) .select_all else null,
        else => null,
    };
}

/// What to tell the user when zigproxy, started through pkexec, has ended.
/// `status` is waitpid's.
fn endedWith(status: c_int, tail: []const u8) []const u8 {
    const signaled = (status & 0x7f) != 0;
    const code = (status >> 8) & 0xff;
    if (!signaled and code == 126) return "没有获得管理员授权。";
    if (!signaled and code == 127 and tail.len == 0) return "pkexec 没能运行 zigproxy（没有授权，或系统里没有 polkit）。";
    return tail;
}

/// Clipboard text as one line: line breaks become the list separator that
/// fields accept, cut at a character boundary.
fn oneLine(text: []const u8, out: []u8) []const u8 {
    return flatten(text, out, ',');
}

/// `text` copied into `out` with line breaks and tabs replaced by `sep`,
/// cut at a character boundary when it does not fit.
fn flatten(text: []const u8, out: []u8, sep: u8) []const u8 {
    var n = @min(text.len, out.len);
    while (n > 0 and n < text.len and (text[n] & 0xC0) == 0x80) n -= 1;
    @memcpy(out[0..n], text[0..n]);
    for (out[0..n]) |*ch| {
        if (ch.* == '\r' or ch.* == '\n' or ch.* == '\t') ch.* = sep;
    }
    return out[0..n];
}

/// Whether gsettings' color-scheme answer asks for dark.
fn prefersDark(answer: []const u8) bool {
    return std.mem.indexOf(u8, answer, "dark") != null;
}

/// The last two lines of a log, on one line, at most 300 bytes.
fn tailOf(text: []const u8, out: []u8) []const u8 {
    var t = std.mem.trimEnd(u8, text, " \t\r\n");
    var lines: usize = 0;
    var start_at: usize = t.len;
    while (start_at > 0 and lines < 2) {
        start_at -= 1;
        if (t[start_at] == '\n') lines += 1;
    }
    if (start_at < t.len and t[start_at] == '\n') start_at += 1;
    t = t[start_at..];
    if (t.len > 300) {
        var cut = t.len - 300;
        while (cut < t.len and (t[cut] & 0xC0) == 0x80) cut += 1;
        t = t[cut..];
    }
    return flatten(t, out, ' ');
}

// ----------------------------------------------------------------- fonts ---

/// What fills in for the built-in fonts, which have no Chinese.
const sans_fallback = "Noto Sans CJK SC,Source Han Sans SC,WenQuanYi Micro Hei,Noto Sans,DejaVu Sans,sans-serif";
const mono_fallback = "Noto Sans Mono CJK SC,Noto Sans CJK SC,DejaVu Sans Mono,monospace";

/// The families to ask Pango for, built-in first. Kept as a list rather
/// than parsed from a string: "Zigproxy Sans 400" would read as size 400.
const families = blk: {
    var out: [fonts.files.len][:0]const u8 = undefined;
    for (fonts.files, 0..) |f, i| {
        const face: fonts.Face = @fromBackingInt(@intCast(i));
        out[i] = std.fmt.comptimePrint("{s},{s}", .{ f.family, if (face.mono()) mono_fallback else sans_fallback });
    }
    break :blk out;
};

/// Makes the built-in fonts known to fontconfig: written once into the
/// app's own directory, then added for this process only.
fn addFonts(gpa: Allocator, io: Io, dir: []const u8) void {
    var path_buf: [600]u8 = undefined;
    const sub = std.fmt.bufPrint(&path_buf, "{s}/fonts", .{dir}) catch return;
    makePath(gpa, sub, 0o700);
    for (fonts.files) |f| {
        const path = std.fmt.bufPrintSentinel(&path_buf, "{s}/fonts/{s}", .{ dir, f.name }, 0) catch continue;
        Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = f.data }) catch continue;
        _ = FcConfigAppFontAddFile(null, path.ptr);
    }
}

// ---------------------------------------------------------------- window ---

const Win = struct {
    gpa: Allocator,
    io: Io,
    dpy: *Display,
    win: Window = 0,
    surface: ?*Surface = null,
    app: *App = undefined,
    u: ui.Ui = undefined,
    input: ui.Input = .{},
    width: i32 = 0,
    height: i32 = 0,
    scale: f32 = 1,
    /// Light, then dark.
    fonts: [2][ui.font_count]?*FontDesc = @splat(@splat(null)),
    sizes: [2][ui.font_count]i32 = @splat(@splat(13)),
    /// For measuring text outside a paint.
    measure_surface: ?*Surface = null,
    measure_cr: ?*Cairo = null,
    measure_layout: ?*Layout = null,
    im: ?*anyopaque = null,
    ic: ?*anyopaque = null,
    ic_spot: bool = false,
    cursors: [3]XID = .{ 0, 0, 0 },
    cursor: ?ui.Cursor = null,
    atoms: struct { delete: Atom = 0, protocols: Atom = 0, clipboard: Atom = 0, utf8: Atom = 0, paste: Atom = 0, net_name: Atom = 0, variant: Atom = 0 } = .{},
    variant_dark: ?bool = null,
    closing: bool = false,
    /// Set by ZIGPROXY_APP_DUMP in builds made with -Dui-dump only: after
    /// each paint, every text drawn and its place go to this file, so a test
    /// can find a button by its label.
    dump: ?[]const u8 = null,
    launcher: Launcher,

    fn setScale(w: *Win, dpi: f32) void {
        w.scale = dpi / 96.0;
        w.u.scale = w.scale;
        for (&w.fonts, &w.sizes, 0..) |*look, *sizes, dark| {
            for (look, sizes, 0..) |*f, *size, i| {
                if (f.*) |old| pango_font_description_free(old);
                const spec = fonts.spec(@fromBackingInt(@intCast(i)), dark == 1);
                size.* = @intFromFloat(@round(spec.size * w.scale));
                f.* = pango_font_description_new();
                if (f.*) |d| {
                    pango_font_description_set_family(d, families[@backingInt(spec.face)].ptr);
                    pango_font_description_set_absolute_size(d, @as(f64, @floatFromInt(size.*)) * PANGO_SCALE);
                    pango_font_description_set_weight(d, spec.face.weight());
                }
            }
        }
    }

    fn fontFor(w: *const Win, font: ui.Font) ?*FontDesc {
        return w.fonts[@intFromBool(w.u.pal.dark)][@backingInt(font)];
    }

    fn sizeOf(w: *const Win, font: ui.Font) i32 {
        return w.sizes[@intFromBool(w.u.pal.dark)][@backingInt(font)];
    }

    fn measure(ctx: *anyopaque, font: ui.Font, s: []const u8) i32 {
        const w: *Win = @ptrCast(@alignCast(ctx));
        if (s.len == 0) return 0;
        const l = w.measure_layout orelse return @intCast(s.len * 7);
        pango_layout_set_font_description(l, w.fontFor(font));
        pango_layout_set_width(l, -1);
        pango_layout_set_ellipsize(l, PANGO_ELLIPSIZE_NONE);
        pango_layout_set_text(l, s.ptr, @intCast(s.len));
        var tw: c_int = 0;
        var th: c_int = 0;
        pango_layout_get_pixel_size(l, &tw, &th);
        return tw;
    }

    /// Runs frames until nothing changes, then repaints.
    fn step(w: *Win) void {
        if (w.width <= 0 or w.height <= 0) return;
        var rounds: usize = 0;
        while (rounds < 4) : (rounds += 1) {
            w.u.begin(w.input, w.width, w.height);
            w.app.frame(&w.u);
            w.u.end();
            w.input = .{ .mouse_x = w.input.mouse_x, .mouse_y = w.input.mouse_y };
            if (w.app.pending != null) {
                // Show the frame first: the action may open a dialog or wait.
                w.paint();
                w.app.runPending();
                continue;
            }
            if (!w.u.dirty) break;
        }
        w.syncLook();
        w.placeSpot();
        w.paint();
    }

    fn syncLook(w: *Win) void {
        const want = w.u.cursor;
        if (w.cursor == null or w.cursor.? != want) {
            w.cursor = want;
            const c = w.cursors[@backingInt(want)];
            if (c != 0) _ = XDefineCursor(w.dpy, w.win, c);
        }
        // Lets desktops that read it (GNOME's) draw a matching title bar.
        const is_dark = w.app.dark();
        if (w.variant_dark == null or w.variant_dark.? != is_dark) {
            w.variant_dark = is_dark;
            const v: []const u8 = if (is_dark) "dark" else "light";
            _ = XChangeProperty(w.dpy, w.win, w.atoms.variant, w.atoms.utf8, 8, 0, v.ptr, @intCast(v.len));
        }
    }

    /// Puts the input method's window at the caret.
    fn placeSpot(w: *Win) void {
        if (!w.ic_spot) return;
        const ic = w.ic orelse return;
        const c = w.u.caret orelse return;
        var spot: XPoint = .{ .x = @intCast(std.math.clamp(c.x, 0, 32767)), .y = @intCast(std.math.clamp(c.y + c.h, 0, 32767)) };
        const list = XVaCreateNestedList(0, @as([*:0]const u8, "spotLocation"), &spot, @as(?*anyopaque, null)) orelse return;
        defer _ = XFree(list);
        _ = XSetICValues(ic, @as([*:0]const u8, "preeditAttributes"), list, @as(?*anyopaque, null));
    }

    fn paint(w: *Win) void {
        const s = w.surface orelse return;
        if (w.width <= 0 or w.height <= 0) return;
        const cr = cairo_create(s) orelse return;
        defer cairo_destroy(cr);
        cairo_push_group(cr);
        w.draw(cr);
        cairo_pop_group_to_source(cr);
        cairo_paint(cr);
        cairo_surface_flush(s);
        _ = XFlush(w.dpy);
        w.writeDump();
    }

    fn writeDump(w: *Win) void {
        const path = w.dump orelse return;
        var out: Io.Writer.Allocating = .init(w.gpa);
        defer out.deinit();
        for (w.u.cmds.items) |cmd| switch (cmd) {
            .text => |t| out.writer.print("{d}\t{d}\t{d}\t{d}\t{s}\n", .{ t.r.x, t.r.y, t.r.w, t.r.h, t.text }) catch return,
            else => {},
        };
        const text = out.toOwnedSlice() catch return;
        defer w.gpa.free(text);
        Io.Dir.cwd().writeFile(w.io, .{ .sub_path = path, .data = text }) catch {};
    }

    fn draw(w: *Win, cr: *Cairo) void {
        const layout = pango_cairo_create_layout(cr) orelse return;
        defer g_object_unref(layout);
        pango_layout_set_single_paragraph_mode(layout, 1);
        for (w.u.cmds.items) |cmd| switch (cmd) {
            .fill => |f| fill(cr, f.r, f.color),
            .frame => |f| {
                const r = f.r;
                const t = f.width;
                fill(cr, .{ .x = r.x, .y = r.y, .w = r.w, .h = t }, f.color);
                fill(cr, .{ .x = r.x, .y = r.bottom() - t, .w = r.w, .h = t }, f.color);
                fill(cr, .{ .x = r.x, .y = r.y, .w = t, .h = r.h }, f.color);
                fill(cr, .{ .x = r.right() - t, .y = r.y, .w = t, .h = r.h }, f.color);
            },
            .line => |l| {
                // Odd widths sit on pixel centres, so a 1px line stays sharp.
                const off: f64 = if (@mod(l.width, 2) == 1) 0.5 else 0;
                source(cr, l.color);
                cairo_set_line_width(cr, @floatFromInt(l.width));
                cairo_move_to(cr, @as(f64, @floatFromInt(l.x0)) + off, @as(f64, @floatFromInt(l.y0)) + off);
                cairo_line_to(cr, @as(f64, @floatFromInt(l.x1)) + off, @as(f64, @floatFromInt(l.y1)) + off);
                cairo_stroke(cr);
            },
            .text => |t| w.drawText(cr, layout, t),
            .clip => |r| {
                cairo_reset_clip(cr);
                rect(cr, r);
                cairo_clip(cr);
            },
            .unclip => cairo_reset_clip(cr),
        };
        cairo_reset_clip(cr);
    }

    fn drawText(w: *Win, cr: *Cairo, layout: *Layout, t: @FieldType(ui.Cmd, "text")) void {
        if (t.text.len == 0 or t.r.w <= 0) return;
        pango_layout_set_font_description(layout, w.fontFor(t.font));
        pango_layout_set_text(layout, t.text.ptr, @intCast(t.text.len));
        pango_layout_set_width(layout, t.r.w * PANGO_SCALE);
        pango_layout_set_ellipsize(layout, PANGO_ELLIPSIZE_END);
        pango_layout_set_alignment(layout, switch (t.@"align") {
            .left => 0,
            .center => 1,
            .right => 2,
        });
        var tw: c_int = 0;
        var th: c_int = 0;
        pango_layout_get_pixel_size(layout, &tw, &th);
        source(cr, t.color);
        // Line up baselines, not boxes: two fonts on one row then agree.
        const base = fonts.baseline(t.r.y, t.r.h, w.sizeOf(t.font));
        const y = base - @divTrunc(pango_layout_get_baseline(layout), PANGO_SCALE);
        cairo_move_to(cr, @floatFromInt(t.r.x), @floatFromInt(y));
        pango_cairo_show_layout(cr, layout);
        if (t.strike) {
            const sw = @min(tw, t.r.w);
            const x0 = switch (t.@"align") {
                .left => t.r.x,
                .center => t.r.x + @divTrunc(t.r.w - sw, 2),
                .right => t.r.right() - sw,
            };
            const mid = base - @divTrunc(w.sizeOf(t.font) * 30, 100);
            fill(cr, .{ .x = x0, .y = mid, .w = sw, .h = @max(1, w.u.px(1)) }, t.color);
        }
    }

    fn key(w: *Win, ev: *XEvent) void {
        var buf: [64]u8 = undefined;
        var sym: KeySym = 0;
        var n: c_int = 0;
        var has_text = false;
        if (w.ic) |ic| {
            var status: c_int = 0;
            n = Xutf8LookupString(ic, &ev.key, &buf, buf.len, &sym, &status);
            has_text = (status == XLookupChars or status == XLookupBoth) and n > 0;
        } else {
            n = XLookupString(&ev.key, &buf, buf.len, &sym, null);
            // Without an input method only ASCII is sure to be UTF-8.
            has_text = n > 0 and buf[0] < 0x80;
        }
        const ctrl = (ev.key.state & ControlMask) != 0;
        if (ctrl and (sym == 'v' or sym == 'V')) return w.requestPaste();
        if (keyFor(sym, ctrl)) |k| return w.input.addKey(k);
        if (ctrl or !has_text) return;
        const text = buf[0..@intCast(@min(n, buf.len))];
        if (text[0] < 0x20 or text[0] == 0x7f) return;
        w.input.addText(text);
    }

    fn requestPaste(w: *Win) void {
        _ = XConvertSelection(w.dpy, w.atoms.clipboard, w.atoms.utf8, w.atoms.paste, w.win, 0);
    }

    fn pasted(w: *Win, ev: *const SelectionEvent) void {
        if (ev.property == 0) return;
        var kind: Atom = 0;
        var format: c_int = 0;
        var n: c_ulong = 0;
        var after: c_ulong = 0;
        var data: ?[*]u8 = null;
        if (XGetWindowProperty(w.dpy, w.win, ev.property, 0, 1024, 1, 0, &kind, &format, &n, &after, &data) != 0) return;
        const p = data orelse return;
        defer _ = XFree(p);
        if (format != 8) return;
        var out: [200]u8 = undefined;
        w.input.addText(oneLine(p[0..@intCast(n)], &out));
    }

    /// Whether the window may close. While zigproxy runs, asks whether to
    /// leave it running or stop it first.
    fn mayClose(w: *Win) bool {
        if (w.app.core != .running) return true;
        switch (w.launcher.ask()) {
            .keep => return true,
            .stop => {
                w.app.stop();
                return true;
            },
            .cancel => return false,
        }
    }
};

fn source(cr: *Cairo, c: ui.Color) void {
    const r: f64 = @floatFromInt((c >> 16) & 0xFF);
    const g: f64 = @floatFromInt((c >> 8) & 0xFF);
    const b: f64 = @floatFromInt(c & 0xFF);
    cairo_set_source_rgb(cr, r / 255, g / 255, b / 255);
}

fn rect(cr: *Cairo, r: ui.Rect) void {
    cairo_rectangle(cr, @floatFromInt(r.x), @floatFromInt(r.y), @floatFromInt(r.w), @floatFromInt(r.h));
}

fn fill(cr: *Cairo, r: ui.Rect, c: ui.Color) void {
    if (r.w <= 0 or r.h <= 0) return;
    source(cr, c);
    rect(cr, r);
    cairo_fill(cr);
}

// -------------------------------------------------------------- launching ---

/// Starts zigproxy through pkexec and watches it; the App's `Host`. Also
/// runs the dialog programs.
const Launcher = struct {
    gpa: Allocator,
    io: Io,
    /// The directory this program is in, where zigproxy should be.
    dir: []const u8,
    log: []const u8,
    /// Where a dialog program's answer is written.
    answer: []const u8,
    pid: ?libc.pid_t = null,

    fn host(l: *Launcher) App.Host {
        return .{ .ctx = l, .start = start, .exited = exited, .pick_program = pickProgram };
    }

    /// Starts `argv` with its output going to `out`. Null if it could not
    /// be started.
    fn spawn(argv: [*:null]const ?[*:0]const u8, out: [*:0]const u8) ?libc.pid_t {
        var fa: libc.FileActions = .{};
        if (libc.posix_spawn_file_actions_init(&fa) != 0) return null;
        defer _ = libc.posix_spawn_file_actions_destroy(&fa);
        _ = libc.posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", libc.O_RDONLY, 0);
        _ = libc.posix_spawn_file_actions_addopen(&fa, 1, out, libc.O_WRONLY | libc.O_CREAT | libc.O_TRUNC, 0o600);
        _ = libc.posix_spawn_file_actions_adddup2(&fa, 1, 2);
        var pid: libc.pid_t = 0;
        if (libc.posix_spawnp(&pid, argv[0].?, &fa, null, argv, libc.environ) != 0) return null;
        return pid;
    }

    /// Runs a dialog program to the end. Its exit code and what it printed,
    /// or null when it could not run.
    fn dialog(l: *Launcher, argv: [*:null]const ?[*:0]const u8, buf: []u8) ?struct { code: c_int, out: []const u8 } {
        const answer = zdup(l.gpa, l.answer) catch return null;
        defer l.gpa.free(answer);
        const pid = spawn(argv, answer) orelse return null;
        var status: c_int = 0;
        if (libc.waitpid(pid, &status, 0) < 0) return null;
        if ((status & 0x7f) != 0) return null;
        const code = (status >> 8) & 0xff;
        // 127: the shell's "not found", which posix_spawnp may also report
        // this way.
        if (code == 127) return null;
        const text = Io.Dir.cwd().readFileAlloc(l.io, l.answer, l.gpa, .limited(1 << 16)) catch return .{ .code = code, .out = "" };
        defer l.gpa.free(text);
        const line = std.mem.trim(u8, text, " \t\r\n");
        const n = @min(line.len, buf.len);
        @memcpy(buf[0..n], line[0..n]);
        return .{ .code = code, .out = buf[0..n] };
    }

    const Choice = enum { keep, stop, cancel };

    fn ask(l: *Launcher) Choice {
        const text = "zigproxy 还在拦截流量。关闭窗口后可以让它在后台继续运行，也可以先停止它。";
        var buf: [256]u8 = undefined;
        const zenity = [_:null]?[*:0]const u8{ "zenity", "--question", "--title=zigproxy", "--text=" ++ text, "--ok-label=留在后台", "--cancel-label=取消", "--extra-button=停止并关闭" };
        if (l.dialog(&zenity, &buf)) |r| {
            if (r.code == 0) return .keep;
            if (std.mem.eql(u8, r.out, "停止并关闭")) return .stop;
            return .cancel;
        }
        const kdialog = [_:null]?[*:0]const u8{ "kdialog", "--title", "zigproxy", "--yesnocancel", text, "--yes-label", "留在后台", "--no-label", "停止并关闭" };
        if (l.dialog(&kdialog, &buf)) |r| {
            return switch (r.code) {
                0 => .keep,
                1 => .stop,
                else => .cancel,
            };
        }
        // No way to ask: leave it running, as closing a window should not
        // change what reaches the network. Opening the app again finds it.
        return .keep;
    }

    fn start(ctx: *anyopaque, launch: App.Launch) App.StartError!void {
        const l: *Launcher = @ptrCast(@alignCast(ctx));
        if (l.pid != null) {
            var none: [0]u8 = undefined;
            _ = exited(ctx, &none);
        }
        var arena_state: std.heap.ArenaAllocator = .init(l.gpa);
        defer arena_state.deinit();
        const a = arena_state.allocator();
        const exe = zprint(a, "{s}/zigproxy", .{l.dir}) catch return error.Failed;
        if (libc.access(exe, libc.X_OK) != 0) return error.NotFound;
        const token = zdup(a, launch.token) catch return error.Failed;
        // Only this user (and root) may read the token.
        _ = libc.chmod(token, 0o600);
        const argv = [_:null]?[*:0]const u8{
            "pkexec",
            exe,
            "run",
            zdup(a, launch.config) catch return error.Failed,
            "--control",
            zprint(a, "{d}", .{launch.port}) catch return error.Failed,
            "--control-token",
            token,
        };
        const log = zdup(a, l.log) catch return error.Failed;
        l.pid = spawn(&argv, log) orelse return error.Failed;
    }

    fn exited(ctx: *anyopaque, buf: []u8) ?[]const u8 {
        const l: *Launcher = @ptrCast(@alignCast(ctx));
        const pid = l.pid orelse return null;
        var status: c_int = 0;
        const r = libc.waitpid(pid, &status, libc.WNOHANG);
        if (r == 0) return null;
        l.pid = null;
        if (r < 0) return "";
        const text = Io.Dir.cwd().readFileAlloc(l.io, l.log, l.gpa, .limited(1 << 20)) catch null;
        defer if (text) |t| l.gpa.free(t);
        const said = endedWith(status, tailOf(text orelse "", buf));
        if (said.ptr == buf.ptr) return said;
        const n = @min(said.len, buf.len);
        @memcpy(buf[0..n], said[0..n]);
        return buf[0..n];
    }

    fn pickProgram(ctx: *anyopaque, buf: []u8) ?[]const u8 {
        const l: *Launcher = @ptrCast(@alignCast(ctx));
        const title = "选择要匹配的程序";
        const zenity = [_:null]?[*:0]const u8{ "zenity", "--file-selection", "--title=" ++ title, "--filename=/usr/bin/" };
        if (l.dialog(&zenity, buf)) |r|
            return if (r.code == 0 and r.out.len > 0) r.out else null;
        const kdialog = [_:null]?[*:0]const u8{ "kdialog", "--title", title, "--getopenfilename", "/usr/bin" };
        if (l.dialog(&kdialog, buf)) |r|
            return if (r.code == 0 and r.out.len > 0) r.out else null;
        return null;
    }
};

/// Whether the desktop asks apps for dark mode (GNOME and most that follow
/// its settings).
fn systemDark(l: *Launcher) bool {
    if (libc.getenv("GTK_THEME")) |t| if (std.mem.indexOf(u8, std.mem.span(t), ":dark") != null) return true;
    var buf: [128]u8 = undefined;
    const argv = [_:null]?[*:0]const u8{ "gsettings", "get", "org.gnome.desktop.interface", "color-scheme" };
    if (l.dialog(&argv, &buf)) |r|
        if (r.code == 0 and prefersDark(r.out)) return true;
    return false;
}

// ------------------------------------------------------------------- run ---

fn createIC(im: *anyopaque, win: Window, style: c_ulong) ?*anyopaque {
    const input_style: [*:0]const u8 = "inputStyle";
    const client: [*:0]const u8 = "clientWindow";
    const focus: [*:0]const u8 = "focusWindow";
    return XCreateIC(im, input_style, style, client, win, focus, win, @as(?*anyopaque, null));
}

/// `s` with a terminating zero, for C.
fn zdup(a: Allocator, s: []const u8) Allocator.Error![:0]u8 {
    const z = try a.alloc(u8, s.len + 1);
    @memcpy(z[0..s.len], s);
    z[s.len] = 0;
    return z[0..s.len :0];
}

fn zprint(a: Allocator, comptime f: []const u8, args: anytype) Allocator.Error![:0]u8 {
    const s = std.fmt.allocPrint(a, f, args) catch return error.OutOfMemory;
    defer a.free(s);
    return zdup(a, s);
}

fn env(name: [*:0]const u8) ?[]const u8 {
    const v = std.mem.span(libc.getenv(name) orelse return null);
    return if (v.len > 0 and v[0] == '/') v else null;
}

/// Makes `path` and the directories above it, giving new ones `mode`.
fn makePath(gpa: Allocator, path: []const u8, mode: c_uint) void {
    const z = zdup(gpa, path) catch return;
    defer gpa.free(z);
    var i: usize = 1;
    while (i < z.len) : (i += 1) {
        if (z[i] != '/') continue;
        z[i] = 0;
        _ = libc.mkdir(z, mode);
        z[i] = '/';
    }
    _ = libc.mkdir(z, mode);
}

pub fn run(gpa: Allocator, io: Io) !u8 {
    _ = libc.setlocale(libc.LC_ALL, "");
    _ = XInitThreads();
    const dpy = XOpenDisplay(null) orelse {
        std.debug.print("zigproxy-app: cannot open the X display; is DISPLAY set?\n", .{});
        return 1;
    };
    defer _ = XCloseDisplay(dpy);

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const home = env("HOME") orelse return error.NoHome;
    const config_dir = if (env("XDG_CONFIG_HOME")) |d| try std.fmt.allocPrint(arena, "{s}/zigproxy", .{d}) else try std.fmt.allocPrint(arena, "{s}/.config/zigproxy", .{home});
    const state_dir = if (env("XDG_STATE_HOME")) |d| try std.fmt.allocPrint(arena, "{s}/zigproxy", .{d}) else try std.fmt.allocPrint(arena, "{s}/.local/state/zigproxy", .{home});
    makePath(gpa, config_dir, 0o755);
    makePath(gpa, state_dir, 0o700);
    // The control token lives here: no one else may look in.
    _ = libc.chmod(try zdup(arena, state_dir), 0o700);
    addFonts(gpa, io, state_dir);

    var self: [4096]u8 = undefined;
    const n = libc.readlink("/proc/self/exe", &self, self.len);
    const exe_path: []const u8 = if (n > 0) self[0..@intCast(n)] else ".";
    const dir = exe_path[0 .. std.mem.lastIndexOfScalar(u8, exe_path, '/') orelse 0];

    var w: Win = .{
        .gpa = gpa,
        .io = io,
        .dpy = dpy,
        .dump = if (desktop_options.ui_dump) env("ZIGPROXY_APP_DUMP") else null,
        .launcher = .{
            .gpa = gpa,
            .io = io,
            .dir = try arena.dupe(u8, if (dir.len > 0) dir else "/"),
            .log = try std.fmt.allocPrint(arena, "{s}/zigproxy.log", .{state_dir}),
            .answer = try std.fmt.allocPrint(arena, "{s}/dialog.txt", .{state_dir}),
        },
    };
    w.measure_surface = cairo_image_surface_create(0, 1, 1);
    if (w.measure_surface) |s| w.measure_cr = cairo_create(s);
    if (w.measure_cr) |cr| w.measure_layout = pango_cairo_create_layout(cr);
    if (w.measure_layout) |l| pango_layout_set_single_paragraph_mode(l, 1);
    defer {
        if (w.measure_layout) |l| g_object_unref(l);
        if (w.measure_cr) |cr| cairo_destroy(cr);
        if (w.measure_surface) |s| cairo_surface_destroy(s);
    }
    w.u = .init(gpa, .{ .ctx = &w, .width = Win.measure });
    defer w.u.deinit();
    defer for (w.fonts) |look| for (look) |f| if (f) |d| pango_font_description_free(d);
    w.setScale(resourceDpi(if (XResourceManagerString(dpy)) |r| std.mem.span(r) else ""));

    w.app = try App.init(gpa, io, w.launcher.host(), .{
        .config = try std.fmt.allocPrint(arena, "{s}/config.json", .{config_dir}),
        .token = try std.fmt.allocPrint(arena, "{s}/control-token", .{state_dir}),
        .port = try std.fmt.allocPrint(arena, "{s}/control-port", .{state_dir}),
        .prefs = try std.fmt.allocPrint(arena, "{s}/desktop.txt", .{config_dir}),
    });
    defer w.app.deinit();
    w.app.system_dark = systemDark(&w.launcher);

    const screen = XDefaultScreen(dpy);
    const width: c_uint = @intCast(w.u.px(1240));
    const height: c_uint = @intCast(w.u.px(820));
    w.win = XCreateSimpleWindow(dpy, XRootWindow(dpy, screen), 0, 0, width, height, 0, 0, XWhitePixel(dpy, screen));
    defer _ = XDestroyWindow(dpy, w.win);
    _ = XSelectInput(dpy, w.win, KeyPressMask | ButtonPressMask | LeaveWindowMask | PointerMotionMask | ExposureMask | StructureNotifyMask | FocusChangeMask);

    w.atoms = .{
        .delete = XInternAtom(dpy, "WM_DELETE_WINDOW", 0),
        .protocols = XInternAtom(dpy, "WM_PROTOCOLS", 0),
        .clipboard = XInternAtom(dpy, "CLIPBOARD", 0),
        .utf8 = XInternAtom(dpy, "UTF8_STRING", 0),
        .paste = XInternAtom(dpy, "ZIGPROXY_PASTE", 0),
        .net_name = XInternAtom(dpy, "_NET_WM_NAME", 0),
        .variant = XInternAtom(dpy, "_GTK_THEME_VARIANT", 0),
    };
    var protocols = [_]Atom{w.atoms.delete};
    _ = XSetWMProtocols(dpy, w.win, &protocols, 1);
    _ = XStoreName(dpy, w.win, "zigproxy");
    _ = XChangeProperty(dpy, w.win, w.atoms.net_name, w.atoms.utf8, 8, 0, "zigproxy", 8);
    var class: ClassHint = .{ .res_name = "zigproxy-app", .res_class = "zigproxy" };
    _ = XSetClassHint(dpy, w.win, &class);
    var hints: SizeHints = .{ .flags = PMinSize, .min_width = w.u.px(980), .min_height = w.u.px(620) };
    XSetWMNormalHints(dpy, w.win, &hints);
    // Arrow, hand, text: ui.Cursor's order.
    w.cursors = .{ XCreateFontCursor(dpy, 68), XCreateFontCursor(dpy, 60), XCreateFontCursor(dpy, 152) };

    // Input methods (fcitx, ibus) for typing Chinese into fields.
    _ = XSetLocaleModifiers("");
    w.im = XOpenIM(dpy, null, null, null);
    if (w.im) |im| {
        w.ic = createIC(im, w.win, XIMPreeditPosition | XIMStatusNothing);
        w.ic_spot = w.ic != null;
        if (w.ic == null) w.ic = createIC(im, w.win, XIMPreeditNothing | XIMStatusNothing);
    }
    defer {
        if (w.ic) |ic| XDestroyIC(ic);
        if (w.im) |im| _ = XCloseIM(im);
    }

    w.surface = cairo_xlib_surface_create(dpy, w.win, XDefaultVisual(dpy, screen), @intCast(width), @intCast(height));
    defer if (w.surface) |s| cairo_surface_destroy(s);
    // Without a window manager no ConfigureNotify follows the map, so the
    // size asked for is the size until told otherwise.
    w.width = @intCast(width);
    w.height = @intCast(height);
    _ = XMapWindow(dpy, w.win);
    w.step();

    var fds = [_]libc.PollFd{.{ .fd = XConnectionNumber(dpy), .events = libc.POLLIN, .revents = 0 }};
    var next_tick = w.app.now() + 1000;
    while (!w.closing) {
        if (XPending(dpy) == 0) {
            const wait = next_tick - w.app.now();
            if (wait > 0) _ = libc.poll(&fds, 1, @intCast(@min(wait, 1000)));
        }
        if (w.app.now() >= next_tick) {
            next_tick = w.app.now() + 1000;
            w.app.tick();
            w.step();
        }
        var changed = false;
        while (XPending(dpy) > 0) {
            var ev: XEvent = undefined;
            _ = XNextEvent(dpy, &ev);
            if (XFilterEvent(&ev, 0) != 0) continue;
            switch (ev.type) {
                Expose => w.paint(),
                ConfigureNotify => {
                    const c = ev.configure;
                    if (c.width != w.width or c.height != w.height) {
                        w.width = c.width;
                        w.height = c.height;
                        if (w.surface) |s| cairo_xlib_surface_set_size(s, c.width, c.height);
                        changed = true;
                    }
                },
                MotionNotify => {
                    w.input.mouse_x = ev.pointer.x;
                    w.input.mouse_y = ev.pointer.y;
                    changed = true;
                },
                LeaveNotify => {
                    w.input.mouse_x = -1;
                    w.input.mouse_y = -1;
                    changed = true;
                },
                ButtonPress => {
                    w.input.mouse_x = ev.pointer.x;
                    w.input.mouse_y = ev.pointer.y;
                    switch (ev.pointer.button) {
                        1 => w.input.pressed = true,
                        4 => w.input.wheel += 1,
                        5 => w.input.wheel -= 1,
                        else => {},
                    }
                    // A click is its own frame, so two in one batch both count.
                    w.step();
                },
                KeyPress => {
                    w.key(&ev);
                    w.step();
                },
                SelectionNotify => {
                    w.pasted(&ev.selection);
                    w.step();
                },
                FocusIn => {
                    if (w.ic) |ic| XSetICFocus(ic);
                    w.app.system_dark = systemDark(&w.launcher);
                    changed = true;
                },
                FocusOut => if (w.ic) |ic| XUnsetICFocus(ic),
                ClientMessage => if (ev.client.data[0] == @as(c_long, @bitCast(w.atoms.delete))) {
                    if (w.mayClose()) w.closing = true;
                },
                else => {},
            }
        }
        if (changed) w.step();
    }
    return 0;
}

test "the display's resolution comes from Xft.dpi" {
    try std.testing.expectEqual(@as(f32, 144), resourceDpi("Xcursor.size:\t24\nXft.dpi:\t144\n"));
    try std.testing.expectEqual(@as(f32, 96), resourceDpi("Xft.antialias:\t1\n"));
    try std.testing.expectEqual(@as(f32, 96), resourceDpi("Xft.dpi: nonsense\n"));
}

test "keys map to editing keys" {
    try std.testing.expectEqual(ui.Key.backspace, keyFor(0xff08, false).?);
    try std.testing.expectEqual(ui.Key.select_all, keyFor('a', true).?);
    try std.testing.expectEqual(@as(?ui.Key, null), keyFor('a', false));
    try std.testing.expectEqual(ui.Key.enter, keyFor(0xff8d, false).?);
}

test "pkexec's own failures are told apart from zigproxy's" {
    try std.testing.expectEqualStrings("没有获得管理员授权。", endedWith(126 << 8, "whatever"));
    try std.testing.expectEqualStrings("error: no such file", endedWith(1 << 8, "error: no such file"));
    try std.testing.expect(endedWith(127 << 8, "").len > 0);
}

test "pasted and logged text becomes one line" {
    var buf: [8]u8 = undefined;
    try std.testing.expectEqualStrings("a,b", oneLine("a\nb", &buf));
    // "中" is three bytes: cut before it rather than through it.
    try std.testing.expectEqualStrings("abcdef", oneLine("abcdef中", &buf));
    var out: [64]u8 = undefined;
    try std.testing.expectEqualStrings("two three", tailOf("one\ntwo\nthree\n", &out));
    try std.testing.expect(prefersDark("'prefer-dark'"));
    try std.testing.expect(!prefersDark("'default'"));
}
