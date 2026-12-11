//! The fonts the app draws with, built into the program so it looks the same
//! on every machine: from IBM Plex Sans and Mono for the light look and from
//! Geist and Geist Mono for the dark one (see ci/make-fonts.py and the OFL
//! texts beside the files). They hold Latin, punctuation and arrows only;
//! Chinese comes from the system's fonts.

const ui = @import("ui.zig");

pub const Face = enum {
    sans400,
    sans600,
    mono400,
    mono500,
    mono600,
    grotesk400,
    grotesk500,
    grotesk600,
    grotesk_mono400,
    grotesk_mono500,

    /// The family name inside the font file.
    pub fn family(f: Face) []const u8 {
        return files[@backingInt(f)].family;
    }
    pub fn weight(f: Face) i32 {
        return files[@backingInt(f)].weight;
    }
    pub fn mono(f: Face) bool {
        return switch (f) {
            .mono400, .mono500, .mono600, .grotesk_mono400, .grotesk_mono500 => true,
            else => false,
        };
    }
};

pub const File = struct { family: []const u8, weight: i32, name: []const u8, data: []const u8 };

/// In the order of `Face`.
pub const files = [_]File{
    .{ .family = "Zigproxy Sans 400", .weight = 400, .name = "ZigproxySans400.ttf", .data = @embedFile("fonts/ZigproxySans400.ttf") },
    .{ .family = "Zigproxy Sans 600", .weight = 600, .name = "ZigproxySans600.ttf", .data = @embedFile("fonts/ZigproxySans600.ttf") },
    .{ .family = "Zigproxy Mono 400", .weight = 400, .name = "ZigproxyMono400.ttf", .data = @embedFile("fonts/ZigproxyMono400.ttf") },
    .{ .family = "Zigproxy Mono 500", .weight = 500, .name = "ZigproxyMono500.ttf", .data = @embedFile("fonts/ZigproxyMono500.ttf") },
    .{ .family = "Zigproxy Mono 600", .weight = 600, .name = "ZigproxyMono600.ttf", .data = @embedFile("fonts/ZigproxyMono600.ttf") },
    .{ .family = "Zigproxy Grotesk 400", .weight = 400, .name = "ZigproxyGrotesk400.ttf", .data = @embedFile("fonts/ZigproxyGrotesk400.ttf") },
    .{ .family = "Zigproxy Grotesk 500", .weight = 500, .name = "ZigproxyGrotesk500.ttf", .data = @embedFile("fonts/ZigproxyGrotesk500.ttf") },
    .{ .family = "Zigproxy Grotesk 600", .weight = 600, .name = "ZigproxyGrotesk600.ttf", .data = @embedFile("fonts/ZigproxyGrotesk600.ttf") },
    .{ .family = "Zigproxy Grotesk Mono 400", .weight = 400, .name = "ZigproxyGroteskMono400.ttf", .data = @embedFile("fonts/ZigproxyGroteskMono400.ttf") },
    .{ .family = "Zigproxy Grotesk Mono 500", .weight = 500, .name = "ZigproxyGroteskMono500.ttf", .data = @embedFile("fonts/ZigproxyGroteskMono500.ttf") },
};

pub const Spec = struct { face: Face, size: f32 };

/// What each kind of text is drawn in, in the light look (design A) and the
/// dark one (design B). Sizes are in pixels at 96 dpi.
pub fn spec(f: ui.Font, dark: bool) Spec {
    if (dark) return switch (f) {
        .body => .{ .face = .grotesk400, .size = 13 },
        .body_bold => .{ .face = .grotesk600, .size = 13 },
        .small => .{ .face = .grotesk400, .size = 12 },
        .mono => .{ .face = .grotesk_mono400, .size = 12 },
        .mono_bold => .{ .face = .grotesk_mono500, .size = 15 },
        .figure => .{ .face = .grotesk_mono500, .size = 30 },
        .index => .{ .face = .grotesk_mono400, .size = 22 },
        .title => .{ .face = .grotesk600, .size = 20 },
    };
    return switch (f) {
        .body => .{ .face = .sans400, .size = 13 },
        .body_bold => .{ .face = .sans600, .size = 13 },
        .small => .{ .face = .sans400, .size = 12 },
        .mono => .{ .face = .mono400, .size = 12 },
        .mono_bold => .{ .face = .mono600, .size = 16 },
        .figure => .{ .face = .mono500, .size = 30 },
        .index => .{ .face = .mono400, .size = 21 },
        .title => .{ .face = .sans600, .size = 17 },
    };
}

/// Where a line of text of this size sits in a box: its baseline, so text in
/// different fonts on one row lines up, with capitals centred.
pub fn baseline(box_y: i32, box_h: i32, size_px: i32) i32 {
    return box_y + @divTrunc(box_h, 2) + @divTrunc(size_px * 35 + 50, 100);
}

/// Whether the built-in fonts draw this character; the rest (Chinese) comes
/// from a system font. Matches the ranges ci/make-fonts.py keeps.
pub fn covers(c: u21) bool {
    return (c >= 0x20 and c < 0x7F) or (c >= 0xA0 and c < 0x180) or (c >= 0x2010 and c < 0x2040) or
        (c >= 0x2190 and c < 0x2194) or c == 0x2212 or c == 0x2264 or c == 0x2265 or c == 0x2715;
}

const std = @import("std");

test "every face has its file, in order" {
    try std.testing.expectEqual(@as(usize, @backingInt(Face.grotesk_mono500)) + 1, files.len);
    for (files) |f| {
        try std.testing.expect(f.data.len > 1000);
        try std.testing.expectEqualStrings("\x00\x01\x00\x00", f.data[0..4]);
    }
    try std.testing.expectEqualStrings("Zigproxy Mono 500", Face.mono500.family());
}

test "Chinese is left to the system's fonts" {
    try std.testing.expect(covers('a'));
    try std.testing.expect(covers(0x2192)); // →
    try std.testing.expect(covers(0x00B7)); // ·
    try std.testing.expect(!covers(0x4E2D)); // 中
    try std.testing.expect(!covers(0xFF0C)); // ，
}
