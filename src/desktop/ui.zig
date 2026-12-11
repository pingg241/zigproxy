//! A small immediate-mode interface: each frame the app describes the whole
//! window, and this file turns that into a list of drawing commands and
//! answers which control was clicked or typed into. It knows nothing of any
//! platform: a backend measures text, draws the commands and feeds input.
//! Tests drive it the same way, with a fixed-width font and no window.

const std = @import("std");
const Allocator = std.mem.Allocator;

pub const Color = u32; // 0xRRGGBB

pub const Rect = struct {
    x: i32 = 0,
    y: i32 = 0,
    w: i32 = 0,
    h: i32 = 0,

    pub fn contains(r: Rect, x: i32, y: i32) bool {
        return x >= r.x and y >= r.y and x < r.x + r.w and y < r.y + r.h;
    }
    pub fn right(r: Rect) i32 {
        return r.x + r.w;
    }
    pub fn bottom(r: Rect) i32 {
        return r.y + r.h;
    }
    pub fn inset(r: Rect, dx: i32, dy: i32) Rect {
        return .{ .x = r.x + dx, .y = r.y + dy, .w = @max(0, r.w - 2 * dx), .h = @max(0, r.h - 2 * dy) };
    }
    /// Cuts `n` pixels off the top and returns them.
    pub fn takeTop(r: *Rect, n: i32) Rect {
        const m = @min(n, r.h);
        const out: Rect = .{ .x = r.x, .y = r.y, .w = r.w, .h = m };
        r.y += m;
        r.h -= m;
        return out;
    }
    pub fn takeLeft(r: *Rect, n: i32) Rect {
        const m = @min(n, r.w);
        const out: Rect = .{ .x = r.x, .y = r.y, .w = m, .h = r.h };
        r.x += m;
        r.w -= m;
        return out;
    }
    pub fn takeRight(r: *Rect, n: i32) Rect {
        const m = @min(n, r.w);
        r.w -= m;
        return .{ .x = r.x + r.w, .y = r.y, .w = m, .h = r.h };
    }
    pub fn intersect(a: Rect, b: Rect) Rect {
        const x0 = @max(a.x, b.x);
        const y0 = @max(a.y, b.y);
        const x1 = @min(a.right(), b.right());
        const y1 = @min(a.bottom(), b.bottom());
        return .{ .x = x0, .y = y0, .w = @max(0, x1 - x0), .h = @max(0, y1 - y0) };
    }
};

/// How many fonts there are; `title` is the last.
pub const font_count = @as(usize, @backingInt(Font.title)) + 1;

pub const Font = enum {
    /// Body text, 13px.
    body,
    body_bold,
    /// Labels and notes, 12px.
    small,
    /// Numbers, addresses, paths: monospaced, 12px.
    mono,
    mono_bold,
    /// Large figures, 28px monospaced.
    figure,
    /// Rule numbers in the chain, 20px monospaced.
    index,
    /// Page titles, 18px.
    title,
};

pub const Align = enum { left, center, right };

pub const Cmd = union(enum) {
    fill: struct { r: Rect, color: Color },
    /// A rectangle's outline, `width` pixels inside it.
    frame: struct { r: Rect, color: Color, width: i32 },
    line: struct { x0: i32, y0: i32, x1: i32, y1: i32, color: Color, width: i32 },
    /// Text in a box: vertically centred, cut with "…" if it does not fit.
    text: struct { r: Rect, text: []const u8, font: Font, color: Color, @"align": Align, strike: bool },
    clip: Rect,
    unclip,
};

pub const Cursor = enum { arrow, hand, text };

pub const Key = enum { backspace, delete, left, right, home, end, enter, escape, tab, select_all };

/// What happened since the last frame.
pub const Input = struct {
    mouse_x: i32 = -1,
    mouse_y: i32 = -1,
    /// The button went down this frame.
    pressed: bool = false,
    /// Wheel movement in notches; positive scrolls up.
    wheel: i32 = 0,
    keys: [16]Key = undefined,
    key_count: usize = 0,
    /// UTF-8 typed this frame, pastes included.
    text: [256]u8 = undefined,
    text_len: usize = 0,

    pub fn addKey(in: *Input, k: Key) void {
        if (in.key_count < in.keys.len) {
            in.keys[in.key_count] = k;
            in.key_count += 1;
        }
    }
    pub fn addText(in: *Input, s: []const u8) void {
        const n = @min(s.len, in.text.len - in.text_len);
        @memcpy(in.text[in.text_len..][0..n], s[0..n]);
        in.text_len += n;
    }
    pub fn typed(in: *const Input) []const u8 {
        return in.text[0..in.text_len];
    }
};

/// Measures text for layout; the backend's fonts.
pub const Measurer = struct {
    ctx: *anyopaque,
    width: *const fn (ctx: *anyopaque, font: Font, text: []const u8) i32,
};

/// The text of an editable field.
pub const TextBuf = struct {
    buf: [512]u8 = undefined,
    len: usize = 0,
    caret: usize = 0,
    /// Ctrl+A: the whole text is selected, so the next edit replaces it.
    all: bool = false,

    pub fn init(s: []const u8) TextBuf {
        var t: TextBuf = .{};
        t.set(s);
        return t;
    }
    pub fn slice(t: *const TextBuf) []const u8 {
        return t.buf[0..t.len];
    }
    pub fn set(t: *TextBuf, s: []const u8) void {
        // Cut on a character boundary, never inside one.
        var n = @min(s.len, t.buf.len);
        while (n > 0 and n < s.len and (s[n] & 0xC0) == 0x80) n -= 1;
        @memcpy(t.buf[0..n], s[0..n]);
        t.len = n;
        t.caret = n;
        t.all = false;
    }
    fn insert(t: *TextBuf, s: []const u8) void {
        var n = @min(s.len, t.buf.len - t.len);
        while (n > 0 and n < s.len and (s[n] & 0xC0) == 0x80) n -= 1;
        std.mem.copyBackwards(u8, t.buf[t.caret + n .. t.len + n], t.buf[t.caret..t.len]);
        @memcpy(t.buf[t.caret..][0..n], s[0..n]);
        t.len += n;
        t.caret += n;
    }
    fn prev(t: *const TextBuf, i: usize) usize {
        var j = i;
        if (j == 0) return 0;
        j -= 1;
        while (j > 0 and (t.buf[j] & 0xC0) == 0x80) j -= 1;
        return j;
    }
    fn next(t: *const TextBuf, i: usize) usize {
        var j = i;
        if (j >= t.len) return t.len;
        j += 1;
        while (j < t.len and (t.buf[j] & 0xC0) == 0x80) j += 1;
        return j;
    }
    fn remove(t: *TextBuf, from: usize, to: usize) void {
        std.mem.copyForwards(u8, t.buf[from .. t.len - (to - from)], t.buf[to..t.len]);
        t.len -= to - from;
        t.caret = from;
    }
    /// Applies keys and typed text; returns whether the text changed.
    pub fn edit(t: *TextBuf, in: *const Input) bool {
        var changed = false;
        for (in.keys[0..in.key_count]) |k| {
            if (t.all) switch (k) {
                .backspace, .delete => {
                    changed = changed or t.len > 0;
                    t.set("");
                    continue;
                },
                .left, .home => {
                    t.all = false;
                    t.caret = 0;
                    continue;
                },
                .right, .end => t.all = false,
                .select_all, .enter, .escape, .tab => {},
            };
            switch (k) {
                .backspace => if (t.caret > 0) {
                    t.remove(t.prev(t.caret), t.caret);
                    changed = true;
                },
                .delete => if (t.caret < t.len) {
                    t.remove(t.caret, t.next(t.caret));
                    changed = true;
                },
                .left => t.caret = t.prev(t.caret),
                .right => t.caret = t.next(t.caret),
                .home => t.caret = 0,
                .end => t.caret = t.len,
                .select_all => t.all = t.len > 0,
                .enter, .escape, .tab => {},
            }
        }
        // Control characters are keys, not text.
        var rest = in.typed();
        while (rest.len > 0) {
            const n = std.unicode.utf8ByteSequenceLength(rest[0]) catch 1;
            const ch = rest[0..@min(n, rest.len)];
            if (ch.len == 1 and (ch[0] < 0x20 or ch[0] == 0x7f)) {
                rest = rest[1..];
                continue;
            }
            if (t.all) t.set("");
            t.insert(ch);
            changed = true;
            rest = rest[ch.len..];
        }
        return changed;
    }
};

pub const Palette = struct {
    bg: Color,
    ink: Color,
    muted: Color,
    /// Strong rules: under the header, around buttons.
    line: Color,
    /// Section dividers.
    soft: Color,
    /// Between table rows.
    faint: Color,
    hover: Color,
    panel: Color,
    proxy: Color,
    direct: Color,
    block: Color,
    danger: Color,
    /// Text on a solid `ink` button.
    on_ink: Color,
    dark: bool,
};

/// Direction A: warm paper, black ink, orange for traffic sent to a proxy.
pub const light: Palette = .{
    .bg = 0xF3F3F0,
    .ink = 0x17181C,
    .muted = 0x5B5D63,
    .line = 0x17181C,
    .soft = 0xD6D6D0,
    .faint = 0xE2E2DD,
    .hover = 0xEBEBE6,
    .panel = 0xFAFAF7,
    .proxy = 0xC2410C,
    .direct = 0x17181C,
    .block = 0x6E7076,
    .danger = 0xB42318,
    .on_ink = 0xF3F3F0,
    .dark = false,
};

/// Direction B: near-black, amber for proxied traffic, blue for direct.
pub const dark: Palette = .{
    .bg = 0x0E0F11,
    .ink = 0xE8E6E1,
    .muted = 0x8E9097,
    .line = 0x34373C,
    .soft = 0x24262A,
    .faint = 0x1C1D21,
    .hover = 0x18191C,
    .panel = 0x15161A,
    .proxy = 0xE9A23B,
    .direct = 0x7AA7E0,
    .block = 0x7B7E85,
    .danger = 0xF07167,
    .on_ink = 0x0E0F11,
    .dark = true,
};

pub const Ui = struct {
    gpa: Allocator,
    /// Text made for this frame; reset at the start of each.
    frame_arena: std.heap.ArenaAllocator,
    cmds: std.ArrayList(Cmd) = .empty,
    measurer: Measurer,
    /// Device pixels per design pixel.
    scale: f32 = 1,
    pal: *const Palette = &light,
    in: Input = .{},
    size: Rect = .{},
    cursor: Cursor = .arrow,
    /// The text field being typed into.
    focus: ?u64 = null,
    focus_claimed: bool = false,
    /// Where the caret is, for placing an input method's window.
    caret: ?Rect = null,
    clips: [8]Rect = undefined,
    clip_depth: usize = 0,
    /// Set when something changed that needs another frame.
    dirty: bool = false,

    pub fn init(gpa: Allocator, measurer: Measurer) Ui {
        return .{ .gpa = gpa, .frame_arena = .init(gpa), .measurer = measurer };
    }

    pub fn deinit(u: *Ui) void {
        u.cmds.deinit(u.gpa);
        u.frame_arena.deinit();
    }

    pub fn begin(u: *Ui, in: Input, width: i32, height: i32) void {
        _ = u.frame_arena.reset(.retain_capacity);
        u.cmds.clearRetainingCapacity();
        u.in = in;
        u.size = .{ .w = width, .h = height };
        u.cursor = .arrow;
        u.caret = null;
        u.focus_claimed = false;
        u.clip_depth = 0;
        u.dirty = false;
        u.fill(u.size, u.pal.bg);
    }

    pub fn end(u: *Ui) void {
        // A click anywhere but in a field ends typing.
        if (u.in.pressed and !u.focus_claimed) u.focus = null;
    }

    pub fn px(u: *const Ui, n: f32) i32 {
        return @intFromFloat(@round(n * u.scale));
    }

    pub fn arena(u: *Ui) Allocator {
        return u.frame_arena.allocator();
    }

    /// Formats text that lives until the next frame.
    pub fn fmt(u: *Ui, comptime f: []const u8, args: anytype) []const u8 {
        return std.fmt.allocPrint(u.arena(), f, args) catch "…";
    }

    /// Whether the field `key` is being typed into.
    pub fn focused(u: *const Ui, key: u64) bool {
        return if (u.focus) |f| f == key else false;
    }

    pub fn id(name: []const u8, index: usize) u64 {
        var h = std.hash.Wyhash.init(index);
        h.update(name);
        return h.final();
    }

    // ------------------------------------------------------------ drawing ---

    fn push(u: *Ui, c: Cmd) void {
        u.cmds.append(u.gpa, c) catch {};
    }
    pub fn fill(u: *Ui, r: Rect, color: Color) void {
        u.push(.{ .fill = .{ .r = r, .color = color } });
    }
    pub fn frame(u: *Ui, r: Rect, color: Color) void {
        u.push(.{ .frame = .{ .r = r, .color = color, .width = @max(1, u.px(1)) } });
    }
    pub fn hline(u: *Ui, x0: i32, x1: i32, y: i32, color: Color) void {
        u.fill(.{ .x = x0, .y = y, .w = x1 - x0, .h = @max(1, u.px(1)) }, color);
    }
    pub fn vline(u: *Ui, x: i32, y0: i32, y1: i32, color: Color) void {
        u.fill(.{ .x = x, .y = y0, .w = @max(1, u.px(1)), .h = y1 - y0 }, color);
    }
    pub fn line(u: *Ui, x0: i32, y0: i32, x1: i32, y1: i32, color: Color, width: i32) void {
        u.push(.{ .line = .{ .x0 = x0, .y0 = y0, .x1 = x1, .y1 = y1, .color = color, .width = width } });
    }
    pub fn text(u: *Ui, r: Rect, s: []const u8, font: Font, color: Color, a: Align) void {
        u.push(.{ .text = .{ .r = r, .text = s, .font = font, .color = color, .@"align" = a, .strike = false } });
    }
    pub fn struck(u: *Ui, r: Rect, s: []const u8, font: Font, color: Color, a: Align) void {
        u.push(.{ .text = .{ .r = r, .text = s, .font = font, .color = color, .@"align" = a, .strike = true } });
    }
    pub fn clip(u: *Ui, r: Rect) void {
        const c = if (u.clip_depth > 0) u.clips[u.clip_depth - 1].intersect(r) else r;
        if (u.clip_depth < u.clips.len) {
            u.clips[u.clip_depth] = c;
            u.clip_depth += 1;
        }
        u.push(.{ .clip = c });
    }
    pub fn unclip(u: *Ui) void {
        if (u.clip_depth > 0) u.clip_depth -= 1;
        if (u.clip_depth > 0) u.push(.{ .clip = u.clips[u.clip_depth - 1] }) else u.push(.unclip);
    }
    pub fn measure(u: *const Ui, font: Font, s: []const u8) i32 {
        return u.measurer.width(u.measurer.ctx, font, s);
    }

    /// A magnifying glass, 14 px, starting at `x` and centred on `cy`.
    pub fn magnifier(u: *Ui, x: i32, cy: i32, color: Color) void {
        // A ring of twelve strokes, then the handle.
        const ring = [_][2]f32{
            .{ 1.0, 0.0 },
            .{ 0.866, 0.5 },
            .{ 0.5, 0.866 },
            .{ 0.0, 1.0 },
            .{ -0.5, 0.866 },
            .{ -0.866, 0.5 },
            .{ -1.0, 0.0 },
            .{ -0.866, -0.5 },
            .{ -0.5, -0.866 },
            .{ 0.0, -1.0 },
            .{ 0.5, -0.866 },
            .{ 0.866, -0.5 },
        };
        const sc: f32 = u.scale;
        const rad: f32 = 4.6 * sc;
        const ox: f32 = @as(f32, @floatFromInt(x)) + 6.0 * sc;
        const oy: f32 = @as(f32, @floatFromInt(cy)) - 1.0 * sc;
        const w = @max(1, u.px(1));
        for (ring, 0..) |a, i| {
            const b = ring[(i + 1) % ring.len];
            u.line(
                @intFromFloat(@round(ox + a[0] * rad)),
                @intFromFloat(@round(oy + a[1] * rad)),
                @intFromFloat(@round(ox + b[0] * rad)),
                @intFromFloat(@round(oy + b[1] * rad)),
                color,
                w,
            );
        }
        const h0 = 3.4 * sc;
        const h1 = 7.6 * sc;
        u.line(@intFromFloat(@round(ox + h0)), @intFromFloat(@round(oy + h0)), @intFromFloat(@round(ox + h1)), @intFromFloat(@round(oy + h1)), color, @max(2, u.px(1.6)));
    }

    /// The mark that shows where traffic went: a filled square for a proxy,
    /// an outline for direct, a struck-through outline for blocked.
    pub fn routeMark(u: *Ui, x: i32, cy: i32, verdict: enum { proxy, direct, block }) void {
        const s = u.px(8);
        const r: Rect = .{ .x = x, .y = cy - @divTrunc(s, 2), .w = s, .h = s };
        switch (verdict) {
            .proxy => u.fill(r, u.pal.proxy),
            .direct => u.push(.{ .frame = .{ .r = r, .color = u.pal.direct, .width = @max(1, u.px(1.5)) } }),
            .block => {
                u.frame(r, u.pal.block);
                u.line(r.x, r.bottom() - 1, r.right() - 1, r.y, u.pal.block, @max(1, u.px(1)));
            },
        }
    }

    // ------------------------------------------------------------- input ---

    fn visible(u: *const Ui, r: Rect) Rect {
        return if (u.clip_depth > 0) u.clips[u.clip_depth - 1].intersect(r) else r;
    }

    pub fn hovered(u: *Ui, r: Rect) bool {
        return u.visible(r).contains(u.in.mouse_x, u.in.mouse_y);
    }

    /// Whether the mouse went down on `r` this frame.
    pub fn clicked(u: *Ui, r: Rect) bool {
        if (u.in.pressed and u.hovered(r)) {
            u.dirty = true;
            return true;
        }
        return false;
    }

    pub fn wheelOver(u: *Ui, r: Rect) i32 {
        return if (u.hovered(r)) u.in.wheel else 0;
    }

    // ----------------------------------------------------------- widgets ---

    pub const ButtonStyle = enum { outline, solid, quiet, danger };

    pub fn button(u: *Ui, r: Rect, label: []const u8, style: ButtonStyle) bool {
        const p = u.pal;
        const hot = u.hovered(r);
        if (hot) u.cursor = .hand;
        switch (style) {
            .solid => {
                u.fill(r, p.ink);
                u.text(r, label, .body_bold, p.on_ink, .center);
            },
            .outline => {
                if (hot) u.fill(r, p.hover);
                u.frame(r, if (p.dark) p.line else p.ink);
                u.text(r, label, .body_bold, p.ink, .center);
            },
            .danger => {
                if (hot) u.fill(r, p.hover);
                u.frame(r, p.danger);
                u.text(r, label, .body_bold, p.danger, .center);
            },
            .quiet => {
                u.text(r, label, .small, if (hot) p.proxy else p.ink, .center);
                if (hot) u.hline(r.x + u.px(4), r.right() - u.px(4), r.bottom() - u.px(5), p.proxy);
            },
        }
        return u.clicked(r);
    }

    /// The width a button needs for its label.
    pub fn buttonWidth(u: *const Ui, label: []const u8) i32 {
        return u.measure(.body_bold, label) + u.px(28);
    }

    /// One of several choices, drawn as joined boxes. Returns the new
    /// choice when one is clicked.
    pub fn segmented(u: *Ui, r: Rect, options: []const []const u8, current: usize) ?usize {
        const p = u.pal;
        var picked: ?usize = null;
        var widths: [8]i32 = undefined;
        var total: i32 = 0;
        for (options, 0..) |o, i| {
            widths[i] = u.measure(.small, o) + u.px(24);
            total += widths[i];
        }
        var x = r.x;
        for (options, 0..) |o, i| {
            const cell: Rect = .{ .x = x, .y = r.y, .w = widths[i], .h = r.h };
            const on = i == current;
            if (on) u.fill(cell, p.ink) else if (u.hovered(cell)) u.fill(cell, p.hover);
            if (u.hovered(cell)) u.cursor = .hand;
            u.text(cell, o, .small, if (on) p.on_ink else p.ink, .center);
            if (i > 0) u.vline(x, r.y, r.bottom(), if (p.dark) p.line else p.ink);
            if (u.clicked(cell)) picked = i;
            x += widths[i];
        }
        u.frame(.{ .x = r.x, .y = r.y, .w = total, .h = r.h }, if (p.dark) p.line else p.ink);
        return picked;
    }

    pub fn segmentedWidth(u: *const Ui, options: []const []const u8) i32 {
        var total: i32 = 0;
        for (options) |o| total += u.measure(.small, o) + u.px(24);
        return total;
    }

    pub fn checkbox(u: *Ui, r: Rect, label: []const u8, value: *bool) bool {
        const p = u.pal;
        const s = u.px(13);
        const box: Rect = .{ .x = r.x, .y = r.y + @divTrunc(r.h - s, 2), .w = s, .h = s };
        const hot = u.hovered(r);
        if (hot) u.cursor = .hand;
        if (value.*) {
            u.fill(box, p.ink);
            const b = box.inset(u.px(3), u.px(3));
            u.line(b.x, b.y + @divTrunc(b.h, 2), b.x + @divTrunc(b.w, 3), b.bottom(), p.on_ink, @max(1, u.px(1.5)));
            u.line(b.x + @divTrunc(b.w, 3), b.bottom(), b.right(), b.y, p.on_ink, @max(1, u.px(1.5)));
        } else u.frame(box, if (hot) p.ink else p.muted);
        u.text(.{ .x = box.right() + u.px(8), .y = r.y, .w = r.w - s - u.px(8), .h = r.h }, label, .small, p.ink, .left);
        if (u.clicked(r)) {
            value.* = !value.*;
            return true;
        }
        return false;
    }

    pub const FieldStyle = struct {
        placeholder: []const u8 = "",
        /// A magnifying glass at the start: a search field.
        search: bool = false,
        mono: bool = false,
        secret: bool = false,
        /// Drawn as a boxed field instead of an underline.
        boxed: bool = true,
    };

    /// An editable line of text. Returns whether the text changed.
    pub fn field(u: *Ui, key: u64, r: Rect, t: *TextBuf, style: FieldStyle) bool {
        const p = u.pal;
        if (u.hovered(r)) u.cursor = .text;
        if (u.clicked(r)) {
            u.focus = key;
            u.focus_claimed = true;
            t.caret = t.len;
            t.all = false;
        }
        // A click elsewhere: `end` clears the focus unless another field took it.
        var changed = false;
        if (u.focused(key) and !u.in.pressed) changed = t.edit(&u.in);
        if (changed) u.dirty = true;

        if (style.boxed) {
            u.fill(r, p.panel);
            u.frame(r, if (u.focused(key)) p.ink else p.soft);
        } else u.hline(r.x, r.right(), r.bottom() - 1, if (u.focused(key)) p.proxy else p.ink);

        const font: Font = if (style.mono) .mono else .body;
        const pad = if (style.boxed) u.px(8) else 0;
        const lead = if (style.search) u.px(22) else 0;
        if (style.search) u.magnifier(r.x + pad, r.y + @divTrunc(r.h, 2), p.muted);
        const inner: Rect = .{ .x = r.x + pad + lead, .y = r.y, .w = r.w - 2 * pad - lead, .h = r.h };
        var shown = t.slice();
        var caret_bytes = t.caret;
        if (style.secret) {
            const n = std.unicode.utf8CountCodepoints(shown) catch shown.len;
            const before = std.unicode.utf8CountCodepoints(shown[0..t.caret]) catch t.caret;
            shown = u.repeat("•", n);
            caret_bytes = before * "•".len;
        }
        u.clip(inner);
        // Keep the caret in view: scroll the text left when it is long.
        const caret_x = u.measure(font, shown[0..caret_bytes]);
        const shift = @max(0, caret_x - inner.w + u.px(2));
        const tr: Rect = .{ .x = inner.x - shift, .y = r.y, .w = inner.w + shift + u.px(400), .h = r.h };
        if (!u.focused(key)) t.all = false;
        if (t.all) {
            const sh = u.px(20);
            const w = u.measure(font, shown);
            u.fill(.{ .x = inner.x - shift, .y = r.y + @divTrunc(r.h - sh, 2), .w = w, .h = sh }, p.hover);
        }
        if (shown.len == 0 and !u.focused(key)) {
            u.text(inner, style.placeholder, font, p.muted, .left);
        } else u.text(tr, shown, font, p.ink, .left);
        if (u.focused(key)) {
            const cx = inner.x + caret_x - shift;
            const ch = u.px(16);
            const cr: Rect = .{ .x = cx, .y = r.y + @divTrunc(r.h - ch, 2), .w = @max(1, u.px(1)), .h = ch };
            u.fill(cr, p.proxy);
            u.caret = cr;
        }
        u.unclip();
        return changed;
    }

    fn repeat(u: *Ui, s: []const u8, n: usize) []const u8 {
        const out = u.arena().alloc(u8, s.len * n) catch return "";
        for (0..n) |i| @memcpy(out[i * s.len ..][0..s.len], s);
        return out;
    }

    /// Whether the focused field got Enter this frame.
    pub fn submitted(u: *const Ui, key: u64) bool {
        if (!u.focused(key)) return false;
        for (u.in.keys[0..u.in.key_count]) |k| if (k == .enter) return true;
        return false;
    }

    /// A vertical scroll position kept by the caller. Applies the wheel when
    /// the mouse is over `view`, and keeps the offset in range.
    pub fn scroll(u: *Ui, view: Rect, content_h: i32, offset: *i32) void {
        const step = u.px(48);
        offset.* -= u.wheelOver(view) * step;
        if (u.wheelOver(view) != 0) u.dirty = true;
        offset.* = std.math.clamp(offset.*, 0, @max(0, content_h - view.h));
        if (content_h > view.h) {
            // A thin bar on the right edge, for orientation only.
            const bar_h = @max(u.px(24), @divTrunc(view.h * view.h, content_h));
            const bar_y = view.y + @divTrunc((view.h - bar_h) * offset.*, @max(1, content_h - view.h));
            u.fill(.{ .x = view.right() - u.px(3), .y = bar_y, .w = u.px(2), .h = bar_h }, u.pal.soft);
        }
    }
};

// ------------------------------------------------------------------ tests ---

const testing = std.testing;

/// Every character is 7 pixels wide: enough to lay out and hit-test.
pub fn fixedWidth(_: *anyopaque, _: Font, s: []const u8) i32 {
    const n = std.unicode.utf8CountCodepoints(s) catch s.len;
    return @intCast(n * 7);
}

pub fn testUi() Ui {
    const ctx: *anyopaque = @ptrFromInt(0x1000);
    return .init(testing.allocator, .{ .ctx = ctx, .width = fixedWidth });
}

test "text fields edit by character, not by byte" {
    var t: TextBuf = .init("ab");
    var in: Input = .{};
    in.addText("中");
    try testing.expect(t.edit(&in));
    try testing.expectEqualStrings("ab中", t.slice());
    in = .{};
    in.addKey(.left);
    in.addKey(.backspace);
    _ = t.edit(&in);
    try testing.expectEqualStrings("a中", t.slice());
    try testing.expectEqual(1, t.caret);
    in = .{};
    in.addKey(.delete);
    in.addText("\x08x");
    _ = t.edit(&in);
    try testing.expectEqualStrings("ax", t.slice());
    in = .{};
    in.addKey(.home);
    in.addKey(.backspace);
    try testing.expect(!t.edit(&in));
}

test "select all, then typing replaces the text" {
    var t: TextBuf = .init("1080");
    var in: Input = .{};
    in.addKey(.select_all);
    in.addText("1081");
    try testing.expect(t.edit(&in));
    try testing.expectEqualStrings("1081", t.slice());
    try testing.expect(!t.all);
    in = .{};
    in.addKey(.select_all);
    in.addKey(.backspace);
    try testing.expect(t.edit(&in));
    try testing.expectEqualStrings("", t.slice());
    t.set("abc");
    in = .{};
    in.addKey(.select_all);
    in.addKey(.left);
    in.addText("x");
    _ = t.edit(&in);
    try testing.expectEqualStrings("xabc", t.slice());
}

test "a click focuses a field, typing fills it, a click elsewhere ends it" {
    var u = testUi();
    defer u.deinit();
    var t: TextBuf = .{};
    const key = Ui.id("filter", 0);
    const r: Rect = .{ .x = 10, .y = 10, .w = 200, .h = 30 };

    var in: Input = .{ .mouse_x = 20, .mouse_y = 20, .pressed = true };
    u.begin(in, 800, 600);
    _ = u.field(key, r, &t, .{});
    u.end();
    try testing.expectEqual(key, u.focus.?);

    in = .{ .mouse_x = 20, .mouse_y = 20 };
    in.addText("curl");
    u.begin(in, 800, 600);
    try testing.expect(u.field(key, r, &t, .{}));
    u.end();
    try testing.expectEqualStrings("curl", t.slice());
    try testing.expect(u.caret != null);

    in = .{ .mouse_x = 500, .mouse_y = 500, .pressed = true };
    u.begin(in, 800, 600);
    _ = u.field(key, r, &t, .{});
    u.end();
    try testing.expectEqual(null, u.focus);
}

test "segmented choices report the clicked one" {
    var u = testUi();
    defer u.deinit();
    const opts = [_][]const u8{ "全部", "代理", "直连" };
    // Each cell: 2 characters at 7px, plus 24px.
    u.begin(.{ .mouse_x = 45, .mouse_y = 5, .pressed = true }, 800, 600);
    try testing.expectEqual(1, u.segmented(.{ .w = 200, .h = 30 }, &opts, 0).?);
    u.end();
    u.begin(.{ .mouse_x = 45, .mouse_y = 5 }, 800, 600);
    try testing.expectEqual(null, u.segmented(.{ .w = 200, .h = 30 }, &opts, 0));
    u.end();
}

test "secret fields show dots" {
    var u = testUi();
    defer u.deinit();
    var t: TextBuf = .init("pässword");
    u.begin(.{}, 800, 600);
    _ = u.field(1, .{ .w = 200, .h = 30 }, &t, .{ .secret = true });
    u.end();
    for (u.cmds.items) |c| switch (c) {
        .text => |tx| try testing.expect(std.mem.indexOf(u8, tx.text, "pä") == null),
        else => {},
    };
}
