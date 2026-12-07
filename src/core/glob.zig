//! Shell-style wildcard matching (`*` any run, `?` one byte), used for process
//! paths and host names. Linear time: a single backtrack point suffices because
//! `*` can only ever need to grow.

const std = @import("std");

pub const Case = enum { sensitive, insensitive };

pub fn match(pattern: []const u8, text: []const u8, comptime case: Case) bool {
    var p: usize = 0;
    var t: usize = 0;
    var star: ?usize = null; // pattern index just past the last `*`
    var resume_at: usize = 0; // text index that `*` currently swallows up to

    while (t < text.len) {
        if (p < pattern.len) switch (pattern[p]) {
            '*' => {
                p += 1;
                star = p;
                resume_at = t;
                continue;
            },
            '?' => {
                p += 1;
                t += 1;
                continue;
            },
            else => |c| if (eql(c, text[t], case)) {
                p += 1;
                t += 1;
                continue;
            },
        };
        // Mismatch: let the last `*` swallow one more byte, or fail.
        p = star orelse return false;
        resume_at += 1;
        t = resume_at;
    }
    return std.mem.allEqual(u8, pattern[p..], '*');
}

inline fn eql(a: u8, b: u8, comptime case: Case) bool {
    return switch (case) {
        .sensitive => a == b,
        .insensitive => std.ascii.toLower(a) == std.ascii.toLower(b),
    };
}

pub fn hasWildcard(pattern: []const u8) bool {
    return std.mem.indexOfAny(u8, pattern, "*?") != null;
}

const testing = std.testing;

test "literal and wildcards" {
    try testing.expect(match("curl", "curl", .sensitive));
    try testing.expect(!match("curl", "curl2", .sensitive));
    try testing.expect(match("*", "", .sensitive));
    try testing.expect(match("*", "anything", .sensitive));
    try testing.expect(match("c?rl", "curl", .sensitive));
    try testing.expect(!match("c?rl", "crl", .sensitive));
    try testing.expect(match("*.example.com", "www.example.com", .sensitive));
    try testing.expect(!match("*.example.com", "example.com", .sensitive));
    try testing.expect(match("a*b*c", "aXXbYYbZc", .sensitive));
    try testing.expect(!match("a*b*c", "aXXbYYbZ", .sensitive));
    try testing.expect(match("**a", "bbba", .sensitive));
    try testing.expect(match("/usr/*/python3*", "/usr/bin/python3.12", .sensitive));
}

test "case folding" {
    try testing.expect(match("CHROME.EXE", "chrome.exe", .insensitive));
    try testing.expect(!match("CHROME.EXE", "chrome.exe", .sensitive));
}

test "pathological backtracking stays linear" {
    const text: [4096]u8 = @splat('a');
    try testing.expect(!match("*a*a*a*a*a*b", &text, .sensitive));
}

test "fuzz: matcher agrees with a naive recursive one" {
    try testing.fuzz({}, struct {
        fn naive(p: []const u8, t: []const u8) bool {
            if (p.len == 0) return t.len == 0;
            return switch (p[0]) {
                '*' => naive(p[1..], t) or (t.len > 0 and naive(p, t[1..])),
                '?' => t.len > 0 and naive(p[1..], t[1..]),
                else => t.len > 0 and p[0] == t[0] and naive(p[1..], t[1..]),
            };
        }
        fn run(_: void, smith: *testing.Smith) !void {
            var pbuf: [8]u8 = undefined;
            var tbuf: [10]u8 = undefined;
            const alphabet = "ab*?";
            const p = pbuf[0..smith.value(u3)];
            const t = tbuf[0..smith.value(u3)];
            for (p) |*c| c.* = alphabet[smith.value(u2)];
            for (t) |*c| c.* = alphabet[smith.value(u1)];
            try testing.expectEqual(naive(p, t), match(p, t, .sensitive));
        }
    }.run, .{});
}
