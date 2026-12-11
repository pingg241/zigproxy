//! The Windows backend: one window, drawn with GDI into an off-screen
//! bitmap, fed with mouse, keyboard and input-method text. zigproxy itself
//! is started through the shell's "runas" verb, so Windows asks for
//! administrator rights once per start and this program never holds them.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const windows = std.os.windows;
const ui = @import("ui.zig");
const App = @import("App.zig");
const fonts = @import("fonts.zig");

const W = std.unicode.utf8ToUtf16LeStringLiteral;

// ------------------------------------------------------------ the API used ---

const BOOL = i32;
const UINT = u32;
const DWORD = u32;
const WORD = u16;
const WPARAM = usize;
const LPARAM = isize;
const LRESULT = isize;
const HWND = *opaque {};
const HDC = *opaque {};
const HINSTANCE = *opaque {};
const HANDLE = *anyopaque;
const HGDIOBJ = *anyopaque;
const HIMC = *anyopaque;
const HKEY = *anyopaque;

const RECT = extern struct { left: i32 = 0, top: i32 = 0, right: i32 = 0, bottom: i32 = 0 };
const POINT = extern struct { x: i32 = 0, y: i32 = 0 };
const SIZE = extern struct { cx: i32 = 0, cy: i32 = 0 };
const MSG = extern struct { hwnd: ?HWND, message: UINT, wParam: WPARAM, lParam: LPARAM, time: DWORD, pt: POINT, lPrivate: DWORD };
const WNDPROC = *const fn (HWND, UINT, WPARAM, LPARAM) callconv(.winapi) LRESULT;
const WNDCLASSEXW = extern struct {
    cbSize: UINT = @sizeOf(WNDCLASSEXW),
    style: UINT = 0,
    lpfnWndProc: WNDPROC,
    cbClsExtra: i32 = 0,
    cbWndExtra: i32 = 0,
    hInstance: ?HINSTANCE = null,
    hIcon: ?HANDLE = null,
    hCursor: ?HANDLE = null,
    hbrBackground: ?HANDLE = null,
    lpszMenuName: ?[*:0]const u16 = null,
    lpszClassName: [*:0]const u16,
    hIconSm: ?HANDLE = null,
};
const PAINTSTRUCT = extern struct { hdc: ?HDC, fErase: BOOL, rcPaint: RECT, fRestore: BOOL, fIncUpdate: BOOL, rgbReserved: [32]u8 };
const MONITORINFO = extern struct { cbSize: DWORD = @sizeOf(MONITORINFO), rcMonitor: RECT = .{}, rcWork: RECT = .{}, dwFlags: DWORD = 0 };
const MINMAXINFO = extern struct { ptReserved: POINT, ptMaxSize: POINT, ptMaxPosition: POINT, ptMinTrackSize: POINT, ptMaxTrackSize: POINT };
const TRACKMOUSEEVENT = extern struct { cbSize: DWORD = @sizeOf(TRACKMOUSEEVENT), dwFlags: DWORD, hwndTrack: HWND, dwHoverTime: DWORD = 0 };
const COMPOSITIONFORM = extern struct { dwStyle: DWORD, ptCurrentPos: POINT, rcArea: RECT = .{} };
const SHELLEXECUTEINFOW = extern struct {
    cbSize: DWORD = @sizeOf(SHELLEXECUTEINFOW),
    fMask: u32 = 0,
    hwnd: ?HWND = null,
    lpVerb: ?[*:0]const u16 = null,
    lpFile: ?[*:0]const u16 = null,
    lpParameters: ?[*:0]const u16 = null,
    lpDirectory: ?[*:0]const u16 = null,
    nShow: i32 = 0,
    hInstApp: ?HINSTANCE = null,
    lpIDList: ?*anyopaque = null,
    lpClass: ?[*:0]const u16 = null,
    hkeyClass: ?HKEY = null,
    dwHotKey: DWORD = 0,
    hIconOrMonitor: ?HANDLE = null,
    hProcess: ?HANDLE = null,
};
const OPENFILENAMEW = extern struct {
    lStructSize: DWORD = @sizeOf(OPENFILENAMEW),
    hwndOwner: ?HWND = null,
    hInstance: ?HINSTANCE = null,
    lpstrFilter: ?[*:0]const u16 = null,
    lpstrCustomFilter: ?[*]u16 = null,
    nMaxCustFilter: DWORD = 0,
    nFilterIndex: DWORD = 0,
    lpstrFile: [*]u16,
    nMaxFile: DWORD,
    lpstrFileTitle: ?[*]u16 = null,
    nMaxFileTitle: DWORD = 0,
    lpstrInitialDir: ?[*:0]const u16 = null,
    lpstrTitle: ?[*:0]const u16 = null,
    Flags: DWORD = 0,
    nFileOffset: WORD = 0,
    nFileExtension: WORD = 0,
    lpstrDefExt: ?[*:0]const u16 = null,
    lCustData: LPARAM = 0,
    lpfnHook: ?*anyopaque = null,
    lpTemplateName: ?[*:0]const u16 = null,
    pvReserved: ?*anyopaque = null,
    dwReserved: DWORD = 0,
    FlagsEx: DWORD = 0,
};

extern "user32" fn RegisterClassExW(class: *const WNDCLASSEXW) callconv(.winapi) u16;
extern "user32" fn CreateWindowExW(ex_style: DWORD, class: [*:0]const u16, name: [*:0]const u16, style: DWORD, x: i32, y: i32, w: i32, h: i32, parent: ?HWND, menu: ?HANDLE, instance: ?HINSTANCE, param: ?*anyopaque) callconv(.winapi) ?HWND;
extern "user32" fn DefWindowProcW(hwnd: HWND, msg: UINT, wp: WPARAM, lp: LPARAM) callconv(.winapi) LRESULT;
extern "user32" fn GetMessageW(msg: *MSG, hwnd: ?HWND, min: UINT, max: UINT) callconv(.winapi) BOOL;
extern "user32" fn TranslateMessage(msg: *const MSG) callconv(.winapi) BOOL;
extern "user32" fn DispatchMessageW(msg: *const MSG) callconv(.winapi) LRESULT;
extern "user32" fn PostQuitMessage(code: i32) callconv(.winapi) void;
extern "user32" fn ShowWindow(hwnd: HWND, cmd: i32) callconv(.winapi) BOOL;
extern "user32" fn UpdateWindow(hwnd: HWND) callconv(.winapi) BOOL;
extern "user32" fn DestroyWindow(hwnd: HWND) callconv(.winapi) BOOL;
extern "user32" fn InvalidateRect(hwnd: HWND, r: ?*const RECT, erase: BOOL) callconv(.winapi) BOOL;
extern "user32" fn BeginPaint(hwnd: HWND, ps: *PAINTSTRUCT) callconv(.winapi) ?HDC;
extern "user32" fn EndPaint(hwnd: HWND, ps: *const PAINTSTRUCT) callconv(.winapi) BOOL;
extern "user32" fn SetTimer(hwnd: ?HWND, id: usize, ms: UINT, func: ?*anyopaque) callconv(.winapi) usize;
extern "user32" fn LoadCursorW(instance: ?HINSTANCE, name: usize) callconv(.winapi) ?HANDLE;
extern "user32" fn LoadIconW(instance: ?HINSTANCE, name: usize) callconv(.winapi) ?HANDLE;
extern "user32" fn SetCursor(cursor: ?HANDLE) callconv(.winapi) ?HANDLE;
extern "user32" fn TrackMouseEvent(e: *TRACKMOUSEEVENT) callconv(.winapi) BOOL;
extern "user32" fn GetDpiForWindow(hwnd: HWND) callconv(.winapi) UINT;
extern "user32" fn SetProcessDpiAwarenessContext(context: isize) callconv(.winapi) BOOL;
extern "user32" fn GetWindowRect(hwnd: HWND, r: *RECT) callconv(.winapi) BOOL;
extern "user32" fn MonitorFromWindow(hwnd: HWND, flags: DWORD) callconv(.winapi) ?HANDLE;
extern "user32" fn GetMonitorInfoW(monitor: HANDLE, info: *MONITORINFO) callconv(.winapi) BOOL;
extern "user32" fn SetWindowPos(hwnd: HWND, after: ?HWND, x: i32, y: i32, w: i32, h: i32, flags: UINT) callconv(.winapi) BOOL;
extern "user32" fn GetKeyState(key: i32) callconv(.winapi) i16;
extern "user32" fn OpenClipboard(hwnd: ?HWND) callconv(.winapi) BOOL;
extern "user32" fn CloseClipboard() callconv(.winapi) BOOL;
extern "user32" fn GetClipboardData(format: UINT) callconv(.winapi) ?HANDLE;
extern "user32" fn FillRect(dc: HDC, r: *const RECT, brush: HGDIOBJ) callconv(.winapi) i32;
extern "user32" fn DrawTextW(dc: HDC, text: [*]const u16, len: i32, r: *RECT, format: UINT) callconv(.winapi) i32;
extern "user32" fn MessageBoxW(hwnd: ?HWND, text: [*:0]const u16, caption: [*:0]const u16, kind: UINT) callconv(.winapi) i32;

extern "gdi32" fn CreateCompatibleDC(dc: ?HDC) callconv(.winapi) ?HDC;
extern "gdi32" fn CreateCompatibleBitmap(dc: HDC, w: i32, h: i32) callconv(.winapi) ?HGDIOBJ;
extern "gdi32" fn SelectObject(dc: HDC, obj: HGDIOBJ) callconv(.winapi) ?HGDIOBJ;
extern "gdi32" fn DeleteObject(obj: HGDIOBJ) callconv(.winapi) BOOL;
extern "gdi32" fn DeleteDC(dc: HDC) callconv(.winapi) BOOL;
extern "gdi32" fn BitBlt(dst: HDC, x: i32, y: i32, w: i32, h: i32, src: HDC, sx: i32, sy: i32, rop: DWORD) callconv(.winapi) BOOL;
extern "gdi32" fn CreateFontW(height: i32, width: i32, escapement: i32, orientation: i32, weight: i32, italic: DWORD, underline: DWORD, strike: DWORD, charset: DWORD, out_precision: DWORD, clip_precision: DWORD, quality: DWORD, pitch: DWORD, face: [*:0]const u16) callconv(.winapi) ?HGDIOBJ;
extern "gdi32" fn AddFontMemResourceEx(data: *anyopaque, len: DWORD, reserved: ?*anyopaque, count: *DWORD) callconv(.winapi) ?HANDLE;
extern "gdi32" fn SetTextAlign(dc: HDC, mode: UINT) callconv(.winapi) UINT;
extern "gdi32" fn ExtTextOutW(dc: HDC, x: i32, y: i32, options: UINT, r: ?*const RECT, text: [*]const u16, len: UINT, dx: ?[*]const i32) callconv(.winapi) BOOL;
extern "gdi32" fn GetTextExtentPoint32W(dc: HDC, text: [*]const u16, len: i32, size: *SIZE) callconv(.winapi) BOOL;
extern "gdi32" fn SetBkMode(dc: HDC, mode: i32) callconv(.winapi) i32;
extern "gdi32" fn SetTextColor(dc: HDC, color: DWORD) callconv(.winapi) DWORD;
extern "gdi32" fn GetStockObject(which: i32) callconv(.winapi) ?HGDIOBJ;
extern "gdi32" fn SetDCBrushColor(dc: HDC, color: DWORD) callconv(.winapi) DWORD;
extern "gdi32" fn CreatePen(style: i32, width: i32, color: DWORD) callconv(.winapi) ?HGDIOBJ;
extern "gdi32" fn MoveToEx(dc: HDC, x: i32, y: i32, old: ?*POINT) callconv(.winapi) BOOL;
extern "gdi32" fn LineTo(dc: HDC, x: i32, y: i32) callconv(.winapi) BOOL;
extern "gdi32" fn IntersectClipRect(dc: HDC, l: i32, t: i32, r: i32, b: i32) callconv(.winapi) i32;
extern "gdi32" fn SelectClipRgn(dc: HDC, rgn: ?HANDLE) callconv(.winapi) i32;

extern "kernel32" fn GetModuleHandleW(name: ?[*:0]const u16) callconv(.winapi) ?HINSTANCE;
extern "kernel32" fn GetModuleFileNameW(module: ?HINSTANCE, buf: [*]u16, size: DWORD) callconv(.winapi) DWORD;
extern "kernel32" fn GetSystemDirectoryW(buf: [*]u16, size: UINT) callconv(.winapi) UINT;
extern "kernel32" fn CreateDirectoryW(path: [*:0]const u16, security: ?*anyopaque) callconv(.winapi) BOOL;
extern "kernel32" fn GetFileAttributesW(path: [*:0]const u16) callconv(.winapi) DWORD;
extern "kernel32" fn WaitForSingleObject(h: HANDLE, ms: DWORD) callconv(.winapi) DWORD;
extern "kernel32" fn GlobalLock(h: HANDLE) callconv(.winapi) ?*anyopaque;
extern "kernel32" fn GlobalUnlock(h: HANDLE) callconv(.winapi) BOOL;
extern "kernel32" fn GetEnvironmentVariableW(name: [*:0]const u16, buf: ?[*]u16, size: DWORD) callconv(.winapi) DWORD;

extern "shell32" fn ShellExecuteExW(info: *SHELLEXECUTEINFOW) callconv(.winapi) BOOL;
extern "comdlg32" fn GetOpenFileNameW(ofn: *OPENFILENAMEW) callconv(.winapi) BOOL;
extern "imm32" fn ImmGetContext(hwnd: HWND) callconv(.winapi) ?HIMC;
extern "imm32" fn ImmReleaseContext(hwnd: HWND, imc: HIMC) callconv(.winapi) BOOL;
extern "imm32" fn ImmSetCompositionWindow(imc: HIMC, form: *const COMPOSITIONFORM) callconv(.winapi) BOOL;
extern "dwmapi" fn DwmSetWindowAttribute(hwnd: HWND, attr: DWORD, value: *const anyopaque, size: DWORD) callconv(.winapi) i32;
extern "advapi32" fn RegGetValueW(key: HKEY, sub: ?[*:0]const u16, value: ?[*:0]const u16, flags: DWORD, kind: ?*DWORD, data: ?*anyopaque, size: ?*DWORD) callconv(.winapi) i32;

const WM_DESTROY = 0x0002;
const WM_SIZE = 0x0005;
const WM_PAINT = 0x000F;
const WM_CLOSE = 0x0010;
const WM_ERASEBKGND = 0x0014;
const WM_SETTINGCHANGE = 0x001A;
const WM_SETCURSOR = 0x0020;
const WM_GETMINMAXINFO = 0x0024;
const WM_KEYDOWN = 0x0100;
const WM_CHAR = 0x0102;
const WM_TIMER = 0x0113;
const WM_MOUSEMOVE = 0x0200;
const WM_LBUTTONDOWN = 0x0201;
const WM_MOUSEWHEEL = 0x020A;
const WM_MOUSELEAVE = 0x02A3;
const WM_DPICHANGED = 0x02E0;

const WS_OVERLAPPEDWINDOW = 0x00CF0000;
const CW_USEDEFAULT: i32 = @bitCast(@as(u32, 0x80000000));
const SW_SHOW = 5;
const SW_HIDE = 0;
const SWP_NOZORDER = 0x0004;
const MONITOR_DEFAULTTONEAREST = 2;
const SWP_NOMOVE = 0x0002;
const SWP_NOACTIVATE = 0x0010;
const DT_CENTER = 0x1;
const DT_RIGHT = 0x2;
const DT_VCENTER = 0x4;
const DT_SINGLELINE = 0x20;
const DT_NOPREFIX = 0x800;
const DT_END_ELLIPSIS = 0x8000;
const DC_BRUSH = 18;
const TRANSPARENT = 1;
const SRCCOPY = 0x00CC0020;
const HTCLIENT = 1;
const TME_LEAVE = 0x2;
const CF_UNICODETEXT = 13;
const CFS_POINT = 0x2;
const VK_CONTROL = 0x11;
const MB_YESNOCANCEL = 0x3;
const MB_ICONQUESTION = 0x20;
const IDYES = 6;
const IDNO = 7;
const SEE_MASK_NOCLOSEPROCESS = 0x40;
const SEE_MASK_FLAG_NO_UI = 0x400;
const OFN_NOCHANGEDIR = 0x8;
const OFN_PATHMUSTEXIST = 0x800;
const OFN_FILEMUSTEXIST = 0x1000;
const OFN_EXPLORER = 0x80000;
const INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF;
const WAIT_OBJECT_0 = 0;
const DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2: isize = -4;
const DWMWA_USE_IMMERSIVE_DARK_MODE = 20;

// ----------------------------------------------------------------- text ---

/// UTF-8 to UTF-16, with U+FFFD for anything invalid; cut to fit.
fn widen(s: []const u8, out: []u16) []u16 {
    var i: usize = 0;
    var n: usize = 0;
    while (i < s.len) {
        var cp: u21 = 0xFFFD;
        var len: usize = 1;
        if (std.unicode.utf8ByteSequenceLength(s[i])) |l| {
            if (i + l <= s.len) {
                if (std.unicode.utf8Decode(s[i..][0..l])) |c| {
                    cp = c;
                    len = l;
                } else |_| {}
            }
        } else |_| {}
        const units: usize = if (cp >= 0x10000) 2 else 1;
        if (n + units > out.len) break;
        if (units == 2) {
            const v = cp - 0x10000;
            out[n] = @intCast(0xD800 + (v >> 10));
            out[n + 1] = @intCast(0xDC00 + (v & 0x3FF));
        } else out[n] = @intCast(cp);
        n += units;
        i += len;
    }
    return out[0..n];
}

fn widenZ(s: []const u8, out: []u16) [:0]u16 {
    const w = widen(s, out[0 .. out.len - 1]);
    out[w.len] = 0;
    return out[0..w.len :0];
}

/// UTF-16 to UTF-8; unpaired surrogates become U+FFFD. Cut to fit.
fn narrow(w: []const u16, out: []u8) []u8 {
    var i: usize = 0;
    var n: usize = 0;
    while (i < w.len) {
        var cp: u21 = w[i];
        i += 1;
        if (cp >= 0xD800 and cp < 0xDC00 and i < w.len and w[i] >= 0xDC00 and w[i] < 0xE000) {
            cp = 0x10000 + ((cp - 0xD800) << 10) + (w[i] - 0xDC00);
            i += 1;
        } else if (cp >= 0xD800 and cp < 0xE000) cp = 0xFFFD;
        const len = std.unicode.utf8CodepointSequenceLength(cp) catch 3;
        if (n + len > out.len) break;
        _ = std.unicode.utf8Encode(cp, out[n..][0..len]) catch break;
        n += len;
    }
    return out[0..n];
}

fn rgb(c: ui.Color) DWORD {
    return ((c & 0xFF) << 16) | (c & 0xFF00) | ((c >> 16) & 0xFF);
}

// ----------------------------------------------------------------- fonts ---

const font_count = ui.font_count;

/// For what the built-in fonts lack: Chinese.
const cjk_face = W("Microsoft YaHei UI");

const face_names = blk: {
    @setEvalBranchQuota(20_000);
    var out: [fonts.files.len][*:0]const u16 = undefined;
    for (fonts.files, 0..) |f, i| out[i] = W(f.family);
    break :blk out;
};

/// Makes the built-in fonts available to this process only.
fn addFonts() void {
    for (fonts.files) |f| {
        var n: DWORD = 0;
        _ = AddFontMemResourceEx(@ptrCast(@constCast(f.data.ptr)), @intCast(f.data.len), null, &n);
    }
}

const TA_BASELINE: UINT = 24;
const ETO_CLIPPED: UINT = 4;

fn isHigh(u: u16) bool {
    return u >= 0xD800 and u < 0xDC00;
}

/// Code units in the character at `i`.
fn unitsAt(text: []const u16, i: usize) usize {
    return if (isHigh(text[i]) and i + 1 < text.len) 2 else 1;
}

/// `n`, moved back so it does not split a surrogate pair.
fn cut(text: []const u16, n: usize) usize {
    return if (n > 0 and n < text.len and isHigh(text[n - 1])) n - 1 else n;
}

/// Whether the character at `i` needs the system's Chinese font.
fn cjkAt(text: []const u16, i: usize) bool {
    const u = text[i];
    if (u >= 0xD800 and u < 0xE000) return true;
    return !fonts.covers(u);
}

/// The end of the run of text in one font that starts at `i`.
fn runEnd(text: []const u16, i: usize) usize {
    const cjk = cjkAt(text, i);
    var j = i;
    while (j < text.len and cjkAt(text, j) == cjk) j += unitsAt(text, j);
    return @min(j, text.len);
}

// ---------------------------------------------------------------- window ---

const Window = struct {
    gpa: Allocator,
    io: Io,
    hwnd: HWND = undefined,
    app: *App = undefined,
    u: ui.Ui = undefined,
    input: ui.Input = .{},
    width: i32 = 0,
    height: i32 = 0,
    scale: f32 = 1,
    /// The built-in font for each kind of text and the Chinese one beside
    /// it, in the light look and then the dark one.
    fonts: [2][font_count]?HGDIOBJ = @splat(@splat(null)),
    cjk: [2][font_count]?HGDIOBJ = @splat(@splat(null)),
    sizes: [2][font_count]i32 = @splat(@splat(13)),
    measure_dc: HDC = undefined,
    tracking: bool = false,
    /// A frame is being built or its action run; input waits.
    busy: bool = false,
    launcher: Launcher,

    fn setScale(w: *Window, dpi: UINT) void {
        w.scale = @as(f32, @floatFromInt(dpi)) / 96.0;
        w.u.scale = w.scale;
        for (&w.fonts, &w.cjk, &w.sizes, 0..) |*set, *cjk, *sizes, dark| {
            for (set, cjk, sizes, 0..) |*f, *c, *size, i| {
                if (f.*) |old| _ = DeleteObject(old);
                if (c.*) |old| _ = DeleteObject(old);
                const spec = fonts.spec(@fromBackingInt(@intCast(i)), dark == 1);
                const px: i32 = @intFromFloat(@round(spec.size * w.scale));
                size.* = px;
                f.* = CreateFontW(-px, 0, 0, 0, spec.face.weight(), 0, 0, 0, 1, 0, 0, 5, 0, face_names[@backingInt(spec.face)]);
                c.* = CreateFontW(-px, 0, 0, 0, if (spec.face.weight() >= 600) 700 else 400, 0, 0, 0, 1, 0, 0, 5, 0, cjk_face);
            }
        }
    }

    fn look(w: *const Window) usize {
        return @intFromBool(w.u.pal.dark);
    }

    /// The width of `text` in `font`, each run in its own font.
    fn textWidth(w: *const Window, dc: HDC, font: ui.Font, text: []const u16) i32 {
        const k = @backingInt(font);
        var total: i32 = 0;
        var i: usize = 0;
        while (i < text.len) {
            const end = runEnd(text, i);
            const f = if (cjkAt(text, i)) w.cjk[w.look()][k] else w.fonts[w.look()][k];
            if (f) |ff| _ = SelectObject(dc, ff);
            var size: SIZE = .{};
            _ = GetTextExtentPoint32W(dc, text[i..end].ptr, @intCast(end - i), &size);
            total += size.cx;
            i = end;
        }
        return total;
    }

    fn measure(ctx: *anyopaque, font: ui.Font, s: []const u8) i32 {
        const w: *Window = @ptrCast(@alignCast(ctx));
        if (s.len == 0) return 0;
        var buf: [1024]u16 = undefined;
        return w.textWidth(w.measure_dc, font, widen(s, &buf));
    }

    /// Runs frames until nothing changes, then has the window repainted.
    fn step(w: *Window) void {
        if (w.busy or w.width <= 0 or w.height <= 0) return;
        w.busy = true;
        defer w.busy = false;
        var rounds: usize = 0;
        while (rounds < 4) : (rounds += 1) {
            w.u.begin(w.input, w.width, w.height);
            w.app.frame(&w.u);
            w.u.end();
            w.input = .{ .mouse_x = w.input.mouse_x, .mouse_y = w.input.mouse_y };
            if (w.app.pending != null) {
                // Show the frame first: the action may open a dialog or wait.
                _ = InvalidateRect(w.hwnd, null, 0);
                _ = UpdateWindow(w.hwnd);
                w.app.runPending();
                continue;
            }
            if (!w.u.dirty) break;
        }
        w.placeComposition();
        _ = InvalidateRect(w.hwnd, null, 0);
    }

    /// Puts the input method's window at the caret.
    fn placeComposition(w: *Window) void {
        const c = w.u.caret orelse return;
        const imc = ImmGetContext(w.hwnd) orelse return;
        defer _ = ImmReleaseContext(w.hwnd, imc);
        const form: COMPOSITIONFORM = .{ .dwStyle = CFS_POINT, .ptCurrentPos = .{ .x = c.x, .y = c.y } };
        _ = ImmSetCompositionWindow(imc, &form);
    }

    fn paint(w: *Window) void {
        var ps: PAINTSTRUCT = undefined;
        const dc = BeginPaint(w.hwnd, &ps) orelse return;
        defer _ = EndPaint(w.hwnd, &ps);
        if (w.width <= 0 or w.height <= 0) return;
        const mem = CreateCompatibleDC(dc) orelse return;
        defer _ = DeleteDC(mem);
        const bmp = CreateCompatibleBitmap(dc, w.width, w.height) orelse return;
        defer _ = DeleteObject(bmp);
        const old = SelectObject(mem, bmp);
        w.draw(mem);
        _ = BitBlt(dc, 0, 0, w.width, w.height, mem, 0, 0, SRCCOPY);
        if (old) |o| _ = SelectObject(mem, o);
    }

    fn draw(w: *Window, dc: HDC) void {
        _ = SetBkMode(dc, TRANSPARENT);
        const brush = GetStockObject(DC_BRUSH) orelse return;
        const old_font = if (w.fonts[0][0]) |f| SelectObject(dc, f) else null;
        defer if (old_font) |f| {
            _ = SelectObject(dc, f);
        };
        for (w.u.cmds.items) |cmd| switch (cmd) {
            .fill => |f| {
                _ = SetDCBrushColor(dc, rgb(f.color));
                _ = FillRect(dc, &toRect(f.r), brush);
            },
            .frame => |f| {
                _ = SetDCBrushColor(dc, rgb(f.color));
                const r = f.r;
                const t = f.width;
                _ = FillRect(dc, &toRect(.{ .x = r.x, .y = r.y, .w = r.w, .h = t }), brush);
                _ = FillRect(dc, &toRect(.{ .x = r.x, .y = r.bottom() - t, .w = r.w, .h = t }), brush);
                _ = FillRect(dc, &toRect(.{ .x = r.x, .y = r.y, .w = t, .h = r.h }), brush);
                _ = FillRect(dc, &toRect(.{ .x = r.right() - t, .y = r.y, .w = t, .h = r.h }), brush);
            },
            .line => |l| {
                const pen = CreatePen(0, l.width, rgb(l.color)) orelse continue;
                defer _ = DeleteObject(pen);
                const old = SelectObject(dc, pen);
                _ = MoveToEx(dc, l.x0, l.y0, null);
                _ = LineTo(dc, l.x1, l.y1);
                if (old) |o| _ = SelectObject(dc, o);
            },
            .text => |t| w.drawText(dc, t),
            .clip => |r| {
                _ = SelectClipRgn(dc, null);
                _ = IntersectClipRect(dc, r.x, r.y, r.right(), r.bottom());
            },
            .unclip => _ = SelectClipRgn(dc, null),
        };
        _ = SelectClipRgn(dc, null);
    }

    fn drawText(w: *Window, dc: HDC, t: @FieldType(ui.Cmd, "text")) void {
        if (t.text.len == 0 or t.r.w <= 0) return;
        var buf: [2048]u16 = undefined;
        var text = widen(t.text, buf[0 .. buf.len - 1]);
        var tw = w.textWidth(dc, t.font, text);
        if (tw > t.r.w) {
            // Cut it with "…" where it no longer fits.
            const dots = [_]u16{0x2026};
            const dw = w.textWidth(dc, t.font, &dots);
            // The longest prefix that still fits beside it, by halving:
            // `lo` always fits, `hi` never does.
            var lo: usize = 0;
            var hi: usize = text.len;
            while (hi - lo > 1) {
                var mid = cut(text, lo + (hi - lo) / 2);
                if (mid <= lo) mid = lo + unitsAt(text, lo);
                if (mid >= hi) break;
                if (w.textWidth(dc, t.font, text[0..mid]) + dw <= t.r.w) lo = mid else hi = mid;
            }
            const n = lo;
            buf[n] = dots[0];
            text = buf[0 .. n + 1];
            tw = w.textWidth(dc, t.font, text);
        }
        const shown_w = @min(tw, t.r.w);
        var x = switch (t.@"align") {
            .left => t.r.x,
            .center => t.r.x + @divTrunc(t.r.w - shown_w, 2),
            .right => t.r.right() - shown_w,
        };
        const k = @backingInt(t.font);
        const size = w.sizes[w.look()][k];
        // Baselines line up, so two fonts on one row agree.
        const base = fonts.baseline(t.r.y, t.r.h, size);
        _ = SetTextAlign(dc, TA_BASELINE);
        _ = SetTextColor(dc, rgb(t.color));
        const clip = toRect(t.r);
        var i: usize = 0;
        while (i < text.len) {
            const end = runEnd(text, i);
            const f = if (cjkAt(text, i)) w.cjk[w.look()][k] else w.fonts[w.look()][k];
            if (f) |ff| _ = SelectObject(dc, ff);
            _ = ExtTextOutW(dc, x, base, ETO_CLIPPED, &clip, text[i..end].ptr, @intCast(end - i), null);
            var sz: SIZE = .{};
            _ = GetTextExtentPoint32W(dc, text[i..end].ptr, @intCast(end - i), &sz);
            x += sz.cx;
            i = end;
        }
        if (t.strike) {
            const x0 = switch (t.@"align") {
                .left => t.r.x,
                .center => t.r.x + @divTrunc(t.r.w - shown_w, 2),
                .right => t.r.right() - shown_w,
            };
            _ = SetDCBrushColor(dc, rgb(t.color));
            const brush = GetStockObject(DC_BRUSH) orelse return;
            const y = base - @divTrunc(size * 30, 100);
            _ = FillRect(dc, &toRect(.{ .x = x0, .y = y, .w = shown_w, .h = @max(1, w.u.px(1)) }), brush);
        }
    }

    fn key(w: *Window, vk: WPARAM) void {
        const ctrl = GetKeyState(VK_CONTROL) < 0;
        const k: ?ui.Key = switch (vk) {
            0x08 => .backspace,
            0x2E => .delete,
            0x25 => .left,
            0x27 => .right,
            0x24 => .home,
            0x23 => .end,
            0x0D => .enter,
            0x1B => .escape,
            0x09 => .tab,
            'A' => if (ctrl) .select_all else null,
            'V' => if (ctrl) blk: {
                w.paste();
                break :blk null;
            } else null,
            else => null,
        };
        if (k) |kk| w.input.addKey(kk);
    }

    fn paste(w: *Window) void {
        if (OpenClipboard(w.hwnd) == 0) return;
        defer _ = CloseClipboard();
        const h = GetClipboardData(CF_UNICODETEXT) orelse return;
        const p = GlobalLock(h) orelse return;
        defer _ = GlobalUnlock(h);
        const text: [*:0]const u16 = @ptrCast(@alignCast(p));
        const wide = std.mem.sliceTo(text, 0);
        var buf: [256]u8 = undefined;
        // One line: line breaks become the list separator fields accept.
        const out = narrow(wide[0..@min(wide.len, 200)], &buf);
        for (out) |*c| {
            if (c.* == '\r' or c.* == '\n' or c.* == '\t') c.* = ',';
        }
        w.input.addText(out);
    }

    /// Text from WM_CHAR, which comes as UTF-16 units: surrogate pairs in
    /// two messages.
    var high_surrogate: u16 = 0;
    fn char(w: *Window, unit: u16) void {
        if (unit >= 0xD800 and unit < 0xDC00) {
            high_surrogate = unit;
            return;
        }
        const pair: [2]u16 = .{ high_surrogate, unit };
        const units: []const u16 = if (unit >= 0xDC00 and unit < 0xE000 and high_surrogate != 0) &pair else pair[1..];
        high_surrogate = 0;
        if (units.len == 1 and units[0] < 0x20) return;
        var buf: [8]u8 = undefined;
        w.input.addText(narrow(units, &buf));
    }
};

fn toRect(r: ui.Rect) RECT {
    return .{ .left = r.x, .top = r.y, .right = r.x + r.w, .bottom = r.y + r.h };
}

var window: ?*Window = null;

fn loword(x: anytype) i32 {
    return @as(i16, @bitCast(@as(u16, @truncate(@as(usize, @bitCast(x))))));
}
fn hiword(x: anytype) i32 {
    return @as(i16, @bitCast(@as(u16, @truncate(@as(usize, @bitCast(x)) >> 16))));
}

fn wndProc(hwnd: HWND, msg: UINT, wp: WPARAM, lp: LPARAM) callconv(.winapi) LRESULT {
    const w = window orelse return DefWindowProcW(hwnd, msg, wp, lp);
    switch (msg) {
        WM_CLOSE => {
            if (w.app.core == .running) {
                const answer = MessageBoxW(hwnd, W("zigproxy 还在拦截流量。\n\n是：关闭窗口，让它在后台继续运行。\n否：先停止 zigproxy，再关闭。"), W("zigproxy"), MB_YESNOCANCEL | MB_ICONQUESTION);
                if (answer == IDNO) {
                    w.app.stop();
                } else if (answer != IDYES) return 0;
            }
            _ = DestroyWindow(hwnd);
            return 0;
        },
        WM_DESTROY => {
            PostQuitMessage(0);
            return 0;
        },
        WM_SIZE => {
            w.width = loword(lp);
            w.height = hiword(lp);
            w.step();
            return 0;
        },
        WM_PAINT => {
            w.paint();
            return 0;
        },
        WM_ERASEBKGND => return 1,
        WM_TIMER => {
            if (!w.busy) w.app.tick();
            w.step();
            return 0;
        },
        WM_MOUSEMOVE => {
            if (!w.tracking) {
                var t: TRACKMOUSEEVENT = .{ .dwFlags = TME_LEAVE, .hwndTrack = hwnd };
                w.tracking = TrackMouseEvent(&t) != 0;
            }
            w.input.mouse_x = loword(lp);
            w.input.mouse_y = hiword(lp);
            w.step();
            return 0;
        },
        WM_MOUSELEAVE => {
            w.tracking = false;
            w.input.mouse_x = -1;
            w.input.mouse_y = -1;
            w.step();
            return 0;
        },
        WM_LBUTTONDOWN => {
            w.input.mouse_x = loword(lp);
            w.input.mouse_y = hiword(lp);
            w.input.pressed = true;
            w.step();
            return 0;
        },
        WM_MOUSEWHEEL => {
            w.input.wheel += @divTrunc(hiword(wp), 120);
            w.step();
            return 0;
        },
        WM_KEYDOWN => {
            w.key(wp);
            w.step();
            return 0;
        },
        WM_CHAR => {
            w.char(@truncate(wp));
            w.step();
            return 0;
        },
        WM_SETCURSOR => if ((lp & 0xFFFF) == HTCLIENT) {
            const id: usize = switch (w.u.cursor) {
                .arrow => 32512,
                .hand => 32649,
                .text => 32513,
            };
            _ = SetCursor(LoadCursorW(null, id));
            return 1;
        },
        WM_GETMINMAXINFO => {
            const info: *MINMAXINFO = @ptrFromInt(@as(usize, @bitCast(lp)));
            info.ptMinTrackSize = .{ .x = w.u.px(980), .y = w.u.px(620) };
            // Never ask for more than the screen has room for, or the
            // window could not be made to fit at a large scale.
            if (workArea(hwnd)) |work| {
                info.ptMinTrackSize.x = @min(info.ptMinTrackSize.x, work.right - work.left);
                info.ptMinTrackSize.y = @min(info.ptMinTrackSize.y, work.bottom - work.top);
            }
            return 0;
        },
        WM_DPICHANGED => {
            w.setScale(@intCast(loword(wp)));
            const r: *const RECT = @ptrFromInt(@as(usize, @bitCast(lp)));
            _ = SetWindowPos(hwnd, null, r.left, r.top, r.right - r.left, r.bottom - r.top, SWP_NOZORDER | SWP_NOACTIVATE);
            w.step();
            return 0;
        },
        WM_SETTINGCHANGE => {
            w.app.system_dark = systemDark();
            titleBar(hwnd, w.app.dark());
            w.step();
        },
        else => {},
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

/// Whether Windows is set to dark mode for apps.
fn systemDark() bool {
    var value: DWORD = 1;
    var size: DWORD = @sizeOf(DWORD);
    const hkcu: HKEY = @ptrFromInt(0x80000001);
    const rc = RegGetValueW(hkcu, W("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize"), W("AppsUseLightTheme"), 0x10, null, &value, &size);
    return rc == 0 and value == 0;
}

fn titleBar(hwnd: HWND, is_dark: bool) void {
    const on: BOOL = @intFromBool(is_dark);
    _ = DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &on, @sizeOf(BOOL));
}

// -------------------------------------------------------------- launching ---

/// Starts zigproxy elevated and watches it; the App's `Host`.
const Launcher = struct {
    gpa: Allocator,
    io: Io,
    hwnd: ?HWND = null,
    /// The directory this program is in, where zigproxy.exe should be.
    dir: []const u8,
    log: []const u8,
    process: ?HANDLE = null,

    fn host(l: *Launcher) App.Host {
        return .{ .ctx = l, .start = start, .exited = exited, .pick_program = pickProgram };
    }

    fn start(ctx: *anyopaque, launch: App.Launch) App.StartError!void {
        const l: *Launcher = @ptrCast(@alignCast(ctx));
        var wbuf: [1024]u16 = undefined;
        const exe = std.fmt.allocPrint(l.gpa, "{s}\\zigproxy.exe", .{l.dir}) catch return error.Failed;
        defer l.gpa.free(exe);
        if (GetFileAttributesW(widenZ(exe, &wbuf).ptr) == INVALID_FILE_ATTRIBUTES) return error.NotFound;

        // Through cmd, so the log goes to a file the app can show when
        // zigproxy fails to start; UTF-8 so its messages read right.
        var sys: [260]u16 = undefined;
        const n = GetSystemDirectoryW(&sys, sys.len);
        if (n == 0 or n >= sys.len) return error.Failed;
        var sys8: [520]u8 = undefined;
        const cmd = std.fmt.allocPrint(l.gpa, "{s}\\cmd.exe", .{narrow(sys[0..n], &sys8)}) catch return error.Failed;
        defer l.gpa.free(cmd);
        const params = std.fmt.allocPrint(l.gpa,
            \\/d /s /c "chcp 65001 >nul & "{s}" run "{s}" --control {d} --control-token "{s}" > "{s}" 2>&1"
        , .{ exe, launch.config, launch.port, launch.token, l.log }) catch return error.Failed;
        defer l.gpa.free(params);

        const wcmd = l.gpa.alloc(u16, cmd.len + 1) catch return error.Failed;
        defer l.gpa.free(wcmd);
        const wparams = l.gpa.alloc(u16, params.len + 1) catch return error.Failed;
        defer l.gpa.free(wparams);
        var info: SHELLEXECUTEINFOW = .{
            .fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI,
            .hwnd = l.hwnd,
            .lpVerb = W("runas"),
            .lpFile = widenZ(cmd, wcmd).ptr,
            .lpParameters = widenZ(params, wparams).ptr,
            .nShow = SW_HIDE,
        };
        if (ShellExecuteExW(&info) == 0) {
            return switch (@backingInt(windows.GetLastError())) {
                1223 => error.Canceled, // ERROR_CANCELLED
                2, 3 => error.NotFound,
                else => error.Failed,
            };
        }
        if (l.process) |old| windows.CloseHandle(old);
        l.process = info.hProcess;
    }

    fn exited(ctx: *anyopaque, buf: []u8) ?[]const u8 {
        const l: *Launcher = @ptrCast(@alignCast(ctx));
        const p = l.process orelse return null;
        if (WaitForSingleObject(p, 0) != WAIT_OBJECT_0) return null;
        windows.CloseHandle(p);
        l.process = null;
        return l.logTail(buf);
    }

    /// The last lines zigproxy logged, as valid UTF-8.
    fn logTail(l: *Launcher, buf: []u8) []const u8 {
        const text = Io.Dir.cwd().readFileAlloc(l.io, l.log, l.gpa, .limited(1 << 20)) catch return "";
        defer l.gpa.free(text);
        var t = std.mem.trimEnd(u8, text, " \t\r\n");
        // Two lines at most, and no more than fits.
        var lines: usize = 0;
        var start_at: usize = t.len;
        while (start_at > 0 and lines < 2) {
            start_at -= 1;
            if (t[start_at] == '\n') lines += 1;
        }
        if (start_at < t.len and t[start_at] == '\n') start_at += 1;
        t = t[start_at..];
        if (t.len > 300) t = t[t.len - 300 ..];
        var wide: [400]u16 = undefined;
        const out = narrow(widen(t, &wide), buf);
        for (out) |*c| {
            if (c.* == '\r' or c.* == '\n') c.* = ' ';
        }
        return out;
    }

    fn pickProgram(ctx: *anyopaque, buf: []u8) ?[]const u8 {
        const l: *Launcher = @ptrCast(@alignCast(ctx));
        var file: [1024]u16 = @splat(0);
        var ofn: OPENFILENAMEW = .{
            .hwndOwner = l.hwnd,
            .lpstrFilter = W("程序 (*.exe)\x00*.exe\x00所有文件\x00*.*\x00"),
            .nFilterIndex = 1,
            .lpstrFile = &file,
            .nMaxFile = file.len,
            .lpstrTitle = W("选择要匹配的程序"),
            .Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_EXPLORER,
        };
        if (GetOpenFileNameW(&ofn) == 0) return null;
        return narrow(std.mem.sliceTo(&file, 0), buf);
    }
};

// ------------------------------------------------------------------- run ---

/// An environment variable as UTF-8, owned by the caller.
fn env(gpa: Allocator, name: [*:0]const u16) ?[]u8 {
    var buf: [1024]u16 = undefined;
    const n = GetEnvironmentVariableW(name, &buf, buf.len);
    if (n == 0 or n >= buf.len) return null;
    const out = gpa.alloc(u8, n * 3) catch return null;
    const s = narrow(buf[0..n], out);
    return gpa.realloc(out, s.len) catch out[0..s.len];
}

fn makeDir(path: []const u8) void {
    var buf: [1024]u16 = undefined;
    _ = CreateDirectoryW(widenZ(path, &buf).ptr, null);
}

pub fn run(gpa: Allocator, io: Io) !u8 {
    _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const roaming = env(arena, W("APPDATA")) orelse return error.NoAppData;
    const local = env(arena, W("LOCALAPPDATA")) orelse roaming;
    const config_dir = try std.fmt.allocPrint(arena, "{s}\\zigproxy", .{roaming});
    const state_dir = try std.fmt.allocPrint(arena, "{s}\\zigproxy", .{local});
    makeDir(config_dir);
    makeDir(state_dir);

    var module: [1024]u16 = undefined;
    const mn = GetModuleFileNameW(null, &module, module.len);
    var module8: [3072]u8 = undefined;
    const exe_path = narrow(module[0..mn], &module8);
    const dir = exe_path[0 .. std.mem.lastIndexOfScalar(u8, exe_path, '\\') orelse 0];

    var win: Window = .{
        .gpa = gpa,
        .io = io,
        .launcher = .{
            .gpa = gpa,
            .io = io,
            .dir = try arena.dupe(u8, dir),
            .log = try std.fmt.allocPrint(arena, "{s}\\zigproxy.log", .{state_dir}),
        },
    };
    addFonts();
    win.measure_dc = CreateCompatibleDC(null) orelse return error.NoDeviceContext;
    defer _ = DeleteDC(win.measure_dc);
    win.u = .init(gpa, .{ .ctx = &win, .width = Window.measure });
    defer win.u.deinit();
    defer for (win.fonts, win.cjk) |set, cjk| {
        for (set) |f| if (f) |font| {
            _ = DeleteObject(font);
        };
        for (cjk) |f| if (f) |font| {
            _ = DeleteObject(font);
        };
    };

    win.app = try App.init(gpa, io, win.launcher.host(), .{
        .config = try std.fmt.allocPrint(arena, "{s}\\config.json", .{config_dir}),
        .token = try std.fmt.allocPrint(arena, "{s}\\control-token", .{state_dir}),
        .port = try std.fmt.allocPrint(arena, "{s}\\control-port", .{state_dir}),
        .prefs = try std.fmt.allocPrint(arena, "{s}\\desktop.txt", .{config_dir}),
    });
    defer win.app.deinit();
    win.app.system_dark = systemDark();

    const instance = GetModuleHandleW(null);
    const class: WNDCLASSEXW = .{
        .lpfnWndProc = wndProc,
        .hInstance = instance,
        .hIcon = LoadIconW(instance, 1) orelse LoadIconW(null, 32512),
        .hCursor = LoadCursorW(null, 32512),
        .lpszClassName = W("zigproxy.desktop"),
    };
    if (RegisterClassExW(&class) == 0) return error.RegisterClassFailed;

    window = &win;
    defer window = null;
    const hwnd = CreateWindowExW(0, W("zigproxy.desktop"), W("zigproxy"), WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, 1240, 820, null, null, instance, null) orelse return error.CreateWindowFailed;
    win.hwnd = hwnd;
    win.launcher.hwnd = hwnd;
    win.setScale(GetDpiForWindow(hwnd));
    // Windows picks where the window starts; keep that, but make the whole
    // window, frame and title bar included, fit the work area of its
    // screen: 1240x820 at 150% is taller than a 1920x1080 screen.
    var placed: RECT = .{};
    _ = GetWindowRect(hwnd, &placed);
    var r: RECT = .{ .left = placed.left, .top = placed.top, .right = placed.left + win.u.px(1240), .bottom = placed.top + win.u.px(820) };
    if (workArea(hwnd)) |work| r = fitInto(r, work);
    _ = SetWindowPos(hwnd, null, r.left, r.top, r.right - r.left, r.bottom - r.top, SWP_NOZORDER);
    titleBar(hwnd, win.app.dark());
    _ = ShowWindow(hwnd, SW_SHOW);
    _ = SetTimer(hwnd, 1, 1000, null);
    win.step();

    var msg: MSG = undefined;
    while (GetMessageW(&msg, null, 0, 0) > 0) {
        _ = TranslateMessage(&msg);
        _ = DispatchMessageW(&msg);
    }
    if (win.launcher.process) |p| windows.CloseHandle(p);
    return 0;
}

/// The work area of the screen the window is on: the screen less the
/// taskbar and docked bars.
fn workArea(hwnd: HWND) ?RECT {
    const monitor = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST) orelse return null;
    var info: MONITORINFO = .{};
    if (GetMonitorInfoW(monitor, &info) == 0) return null;
    return info.rcWork;
}

/// `want` made no bigger than `work` and moved inside it, only as far as
/// it has to.
fn fitInto(want: RECT, work: RECT) RECT {
    const w = @min(want.right - want.left, work.right - work.left);
    const h = @min(want.bottom - want.top, work.bottom - work.top);
    const x = std.math.clamp(want.left, work.left, work.right - w);
    const y = std.math.clamp(want.top, work.top, work.bottom - h);
    return .{ .left = x, .top = y, .right = x + w, .bottom = y + h };
}

test "a window is made to fit the work area" {
    const work: RECT = .{ .left = 0, .top = 0, .right = 1920, .bottom = 1008 };
    // 1240x820 at 150%, where Windows put it on the CI machine.
    try std.testing.expectEqual(RECT{ .left = 60, .top = 0, .right = 1920, .bottom = 1008 }, fitInto(.{ .left = 228, .top = 228, .right = 2088, .bottom = 1458 }, work));
    // Fits already: left alone.
    try std.testing.expectEqual(RECT{ .left = 104, .top = 104, .right = 1344, .bottom = 924 }, fitInto(.{ .left = 104, .top = 104, .right = 1344, .bottom = 924 }, work));
    // Only hangs off the right: moved left, size kept.
    try std.testing.expectEqual(RECT{ .left = 680, .top = 50, .right = 1920, .bottom = 870 }, fitInto(.{ .left = 900, .top = 50, .right = 2140, .bottom = 870 }, work));
    // A work area that does not start at the origin, as on a second screen.
    const right: RECT = .{ .left = 1920, .top = 40, .right = 3200, .bottom = 1024 };
    try std.testing.expectEqual(RECT{ .left = 1920, .top = 40, .right = 3200, .bottom = 1024 }, fitInto(.{ .left = 1800, .top = 0, .right = 3660, .bottom = 1230 }, right));
}

test "text crosses between UTF-8 and UTF-16" {
    var wide: [16]u16 = undefined;
    const w = widen("a中😀", &wide);
    try std.testing.expectEqualSlices(u16, &.{ 'a', 0x4E2D, 0xD83D, 0xDE00 }, w);
    var back: [16]u8 = undefined;
    try std.testing.expectEqualStrings("a中😀", narrow(w, &back));
    try std.testing.expectEqualSlices(u16, &.{ 'a', 0xFFFD, 'b' }, widen("a\xffb", &wide));
    try std.testing.expectEqualStrings("\u{FFFD}", narrow(&.{0xD800}, &back));
    try std.testing.expectEqual(0x0C41C2, rgb(0xC2410C));
}

test "a cut never splits a surrogate pair" {
    const s = [_]u16{ 'a', 0xD83D, 0xDE00, 'b' };
    try std.testing.expectEqual(@as(usize, 1), cut(&s, 1));
    try std.testing.expectEqual(@as(usize, 1), cut(&s, 2));
    try std.testing.expectEqual(@as(usize, 3), cut(&s, 3));
    try std.testing.expectEqual(@as(usize, 4), cut(&s, 4));
}
