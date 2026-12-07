//! Reflected connections reach the relay as inbound traffic on the
//! interface the application used. Windows Firewall lets loopback through
//! but, for a program it has no rule for, drops the rest whenever it
//! cannot ask (a service, or a network classed Public, as VPN adapters
//! usually are), and the application times out.
//!
//! So while interception runs, this program allows TCP to the relay's
//! port, for its own executable only. That opens nothing the packet filter
//! does not already close: it drops every packet for that port that this
//! program did not reflect. The rule is removed when interception stops.
//!
//! A run that is killed cannot remove its rule, so every start sweeps away
//! the leftovers. Each rule has an id of its own (Windows keeps ids
//! unique, unlike display names) naming the process and port it serves,
//! and sits in a group of ours. A leftover is one whose process no longer
//! listens on its port, and it is removed, by id, only if it is in every
//! other way exactly what this program makes: anything else stays, with a
//! word on how to remove it by hand. The rules are managed with
//! PowerShell's NetSecurity cmdlets, whose output, unlike netsh's, reads
//! the same in every language.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const owners = @import("owners.zig");

const log = std.log.scoped(.windows);

/// Where our rules live; nothing outside it is ever touched.
pub const group = "zigproxy";

/// One of our rules: the relay port it opens and the process it is for.
pub const Rule = struct {
    pid: u32,
    port: u16,
    /// So that an id is never reused, even by a process that gets an old
    /// one's pid.
    nonce: u64,

    const prefix = "zigproxy-relay-";

    /// The rule for this process's relay, added. Null if it could not be
    /// added: interception goes on without it.
    pub fn add(io: Io, relay_port: u16) ?Rule {
        var nonce: [8]u8 = undefined;
        io.random(&nonce);
        const r: Rule = .{ .pid = std.os.windows.GetCurrentProcessId(), .port = relay_port, .nonce = @bitCast(nonce) };
        var exe_buf: [std.fs.max_path_bytes]u8 = undefined;
        const exe = ownExe(io, &exe_buf);
        var script: Script = .{};
        script.print("New-NetFirewallRule -Name {f} -DisplayName 'zigproxy relay on port {d}' -Group '" ++ group ++ "' " ++
            "-Description 'Lets connections that zigproxy reflects reach its relay; removed when zigproxy stops.' " ++
            "-Direction Inbound -Action Allow -Profile Any -Protocol TCP -LocalPort {d} -Program {f} | Out-Null", .{ quoted(r.id().slice()), r.port, r.port, quoted(exe) });
        if (exe.len == 0 or !script.run(io)) {
            log.warn("could not allow TCP port {d} through Windows Firewall; connections to other machines may time out", .{relay_port});
            return null;
        }
        return r;
    }

    /// Removes the rule; if it cannot, says how to by hand.
    pub fn remove(r: Rule, io: Io) bool {
        if (removeAll(io, &.{r})) return true;
        log.warn("could not remove the Windows Firewall rule {s}; remove it with: Remove-NetFirewallRule -Name {s}", .{ r.id().slice(), r.id().slice() });
        return false;
    }

    /// Whether the rule is in place.
    pub fn exists(r: Rule, io: Io) bool {
        var script: Script = .{};
        script.print("Get-NetFirewallRule -Name {f} | Out-Null", .{quoted(r.id().slice())});
        return script.run(io);
    }

    pub const Id = struct {
        buf: [prefix.len + 10 + 1 + 5 + 1 + 16]u8,
        len: usize,

        pub fn slice(i: *const Id) []const u8 {
            return i.buf[0..i.len];
        }
    };

    pub fn id(r: Rule) Id {
        var out: Id = undefined;
        out.len = (std.fmt.bufPrint(&out.buf, prefix ++ "{d}-{d}-{x:0>16}", .{ r.pid, r.port, r.nonce }) catch unreachable).len;
        return out;
    }

    /// The rule an id stands for, if it is exactly one of ours.
    pub fn parse(name: []const u8) ?Rule {
        if (!std.mem.startsWith(u8, name, prefix)) return null;
        var parts = std.mem.splitScalar(u8, name[prefix.len..], '-');
        const r: Rule = .{
            .pid = std.fmt.parseUnsigned(u32, parts.next().?, 10) catch return null,
            .port = std.fmt.parseUnsigned(u16, parts.next() orelse return null, 10) catch return null,
            .nonce = std.fmt.parseUnsigned(u64, parts.next() orelse return null, 16) catch return null,
        };
        // One spelling per rule: "...-007-80-…", or a fourth part, is not ours.
        return if (std.mem.eql(u8, r.id().slice(), name)) r else null;
    }
};

/// A rule in our group, and whether it is in every way what `Rule.add`
/// makes for the executable asked about.
pub const Found = struct { rule: Rule, ours: bool };

/// Every rule in our group with an id like ours: running instances' and
/// leftovers alike; ours if made by `exe`.
pub fn list(gpa: Allocator, io: Io, exe: []const u8) ![]Found {
    var script: Script = .{};
    // A group with no rules is "not found". A rule another run is adding or
    // removing can fail to be read for a moment: it is read again, and
    // passed over once asking for it says it is not found. Any other
    // error, or one that lasts, fails.
    // The errors passed over still mark the script failed (`$?`), so it
    // ends with an explicit success.
    script.print(
        \\$rules = @(Get-NetFirewallRule -Group '{s}' -ErrorAction SilentlyContinue -ErrorVariable failed)
        \\if ($failed | Where-Object {{ $_.CategoryInfo.Category -ne 'ObjectNotFound' }}) {{ [Console]::Error.WriteLine($failed -join '; '); exit 2 }}
        \\foreach ($r in $rules) {{
        \\  $read = $false
        \\  for ($try = 1; $try -le 5; $try++) {{
        \\    try {{ $p = $r | Get-NetFirewallPortFilter; $a = $r | Get-NetFirewallAddressFilter; $x = $r | Get-NetFirewallApplicationFilter; $read = $true; break }}
        \\    catch {{
        \\      $null = Get-NetFirewallRule -Name $r.Name -ErrorAction SilentlyContinue -ErrorVariable gone
        \\      if ($gone -and $gone[0].CategoryInfo.Category -eq 'ObjectNotFound') {{ break }}
        \\      if ($try -eq 5) {{ throw }}
        \\      Start-Sleep -Milliseconds 200
        \\    }}
        \\  }}
        \\  if (-not $read) {{ continue }}
        \\  ($r.Name, $r.Direction, $r.Action, $r.Profile, $p.Protocol, ($p.LocalPort -join ','), ($a.LocalAddress -join ','), ($a.RemoteAddress -join ','), $x.Program) -join '|'
        \\}}
        \\exit 0
    , .{group});
    const out = try script.output(gpa, io);
    defer gpa.free(out);
    return parseListing(gpa, out, exe);
}

/// This program's path; "" if unknown, which matches no rule.
fn ownExe(io: Io, buf: *[std.fs.max_path_bytes]u8) []const u8 {
    return buf[0 .. std.process.executablePath(io, buf) catch 0];
}

/// One `id|direction|action|profile|protocol|local port|local address|
/// remote address|program` line per rule.
fn parseListing(gpa: Allocator, listing: []const u8, exe: []const u8) Allocator.Error![]Found {
    var found: std.ArrayList(Found) = .empty;
    errdefer found.deinit(gpa);
    var lines = std.mem.tokenizeAny(u8, listing, "\r\n");
    lines: while (lines.next()) |line| {
        var fields: [9][]const u8 = undefined;
        var it = std.mem.splitScalar(u8, line, '|');
        for (&fields) |*f| f.* = it.next() orelse continue :lines;
        if (it.next() != null) continue;
        const r = Rule.parse(fields[0]) orelse continue;
        var port_buf: [5]u8 = undefined;
        const expected = [_][]const u8{ "Inbound", "Allow", "Any", "TCP", std.fmt.bufPrint(&port_buf, "{d}", .{r.port}) catch unreachable, "Any", "Any" };
        const ours = for (expected, fields[1..8]) |e, f| {
            if (!std.mem.eql(u8, e, f)) break false;
        } else exe.len > 0 and std.ascii.eqlIgnoreCase(exe, fields[8]);
        try found.append(gpa, .{ .rule = r, .ours = ours });
    }
    return found.toOwnedSlice(gpa);
}

/// Removes the rules left by runs that were killed or crashed: those whose
/// process no longer listens on their port, and that are exactly ours.
/// Whatever stays is logged with how to finish the job by hand.
pub fn sweep(gpa: Allocator, io: Io) void {
    var exe_buf: [std.fs.max_path_bytes]u8 = undefined;
    const found = list(gpa, io, ownExe(io, &exe_buf)) catch |err| {
        log.warn("could not list Windows Firewall rules ({t}), so any left by a run that was killed stay; " ++
            "they are in the group '" ++ group ++ "', and one whose process is gone can be removed with: Remove-NetFirewallRule -Name <its name>", .{err});
        return;
    };
    defer gpa.free(found);
    var table: owners.Table = .{ .gpa = gpa };
    defer table.deinit();
    var gone: std.ArrayList(Rule) = .empty;
    defer gone.deinit(gpa);
    for (found) |f| {
        const r = f.rule;
        const live = table.listening(r.pid, r.port) orelse {
            log.warn("could not read the TCP table, so Windows Firewall rules left by earlier runs stay", .{});
            return;
        };
        if (live) {
            if (f.ours and r.pid != std.os.windows.GetCurrentProcessId())
                log.warn("another run of this program (process {d}) relays on port {d}; two runs at once relay each other's connections", .{ r.pid, r.port });
        } else if (!f.ours) {
            log.warn("left the Windows Firewall rule {s} in place: it is not quite as this program makes them; " ++
                "if it is a leftover of zigproxy's, remove it with: Remove-NetFirewallRule -Name {s}", .{ r.id().slice(), r.id().slice() });
        } else gone.append(gpa, r) catch return log.warn("out of memory sweeping Windows Firewall rules", .{});
    }
    if (gone.items.len == 0) return;
    if (removeAll(io, gone.items)) {
        for (gone.items) |r| log.info("removed the Windows Firewall rule {s}, left by a run that did not stop cleanly", .{r.id().slice()});
    } else log.warn("could not remove {d} Windows Firewall rules left by runs that did not stop cleanly; they are in the group '" ++ group ++ "'", .{gone.items.len});
}

/// Removes rules by id, all at once.
fn removeAll(io: Io, rules: []const Rule) bool {
    var script: Script = .{};
    script.print("Remove-NetFirewallRule -Name ", .{});
    for (rules, 0..) |r, n| script.print("{s}{f}", .{ if (n == 0) "" else ",", quoted(r.id().slice()) });
    return script.run(io);
}

/// A PowerShell script, handed over encoded, so that no character of it is
/// ever taken for part of the command line. Any error stops it.
pub const Script = struct {
    buf: [capacity]u8 = undefined,
    len: usize = 0,
    /// A print did not fit: the script is never run.
    overflow: bool = false,

    const capacity = 4096;
    /// Errors stop the script and are written to stderr as plain text (not
    /// the CLIXML PowerShell writes when it thinks a shell is reading).
    const preamble =
        \\$ErrorActionPreference = 'Stop'
        \\$ProgressPreference = 'SilentlyContinue'
        \\trap { $m = "$_ ($($_.CategoryInfo.Category) at line $($_.InvocationInfo.ScriptLineNumber))"; [Console]::Error.WriteLine($m); [Console]::Out.WriteLine("error: $m"); exit 1 }
        \\
    ;
    const head = [_][]const u8{ "powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand" };
    const encoded_max = std.base64.standard.Encoder.calcSize(2 * (preamble.len + capacity));

    pub fn print(s: *Script, comptime fmt: []const u8, args: anytype) void {
        const out = std.fmt.bufPrint(s.buf[s.len..], fmt, args) catch {
            s.overflow = true;
            return;
        };
        s.len += out.len;
    }

    /// Whether it ran and succeeded.
    pub fn run(s: *const Script, io: Io) bool {
        var arg_buf: [encoded_max]u8 = undefined;
        const encoded = s.encode(&arg_buf) orelse return false;
        var child = std.process.spawn(io, .{
            .argv = &(head ++ .{encoded}),
            .stdin = .ignore,
            .stdout = .ignore,
            .stderr = .ignore,
            .create_no_window = true,
        }) catch return false;
        const term = child.wait(io) catch return false;
        return term == .exited and term.exited == 0;
    }

    /// Its output, if it succeeded.
    fn output(s: *const Script, gpa: Allocator, io: Io) ![]u8 {
        var arg_buf: [encoded_max]u8 = undefined;
        const encoded = s.encode(&arg_buf) orelse return error.ScriptTooLong;
        const ran = try std.process.run(gpa, io, .{ .argv = &(head ++ .{encoded}), .create_no_window = true });
        defer gpa.free(ran.stderr);
        if (ran.term != .exited or ran.term.exited != 0) {
            defer gpa.free(ran.stdout);
            const said = std.mem.trim(u8, ran.stderr, " \r\n");
            const out = std.mem.trim(u8, ran.stdout, " \r\n");
            const last = out[if (std.mem.lastIndexOfScalar(u8, out, '\n')) |i| i + 1 else 0..];
            log.warn("PowerShell failed ({any}): {s} {s}", .{ ran.term, said[0..@min(said.len, 600)], last });
            return error.PowerShellFailed;
        }
        return ran.stdout;
    }

    /// Base64 of the UTF-16LE text, after the preamble.
    fn encode(s: *const Script, out: *[encoded_max]u8) ?[]const u8 {
        if (s.overflow) return null;
        var text: [preamble.len + capacity]u8 = undefined;
        text[0..preamble.len].* = preamble.*;
        @memcpy(text[preamble.len..][0..s.len], s.buf[0..s.len]);
        const all = text[0 .. preamble.len + s.len];
        var wide: [text.len]u16 = undefined;
        const n = std.unicode.wtf8ToWtf16Le(&wide, all) catch return null;
        for (wide[0..n]) |*c| c.* = std.mem.nativeToLittle(u16, c.*);
        return std.base64.standard.Encoder.encode(out, std.mem.sliceAsBytes(wide[0..n]));
    }
};

/// Text as a single-quoted PowerShell string, whatever is in it.
fn quoted(text: []const u8) Quoted {
    return .{ .text = text };
}

const Quoted = struct {
    text: []const u8,

    pub fn format(q: Quoted, w: *Io.Writer) Io.Writer.Error!void {
        try w.writeByte('\'');
        var it = std.unicode.Wtf8View.initUnchecked(q.text).iterator();
        while (it.nextCodepointSlice()) |c| {
            // PowerShell takes the curly quotes for ' too; doubling escapes any.
            const cp = std.unicode.wtf8Decode(c) catch 0;
            if (cp == '\'' or (cp >= 0x2018 and cp <= 0x201b)) try w.writeAll(c);
            try w.writeAll(c);
        }
        try w.writeByte('\'');
    }
};

test "only ids exactly like ours are ours" {
    const t = std.testing;
    const r: Rule = .{ .pid = 4242, .port = 24010, .nonce = 0xabc };
    try t.expectEqualStrings("zigproxy-relay-4242-24010-0000000000000abc", r.id().slice());
    try t.expectEqual(r, Rule.parse("zigproxy-relay-4242-24010-0000000000000abc").?);
    for ([_][]const u8{
        "zigproxy-relay-4242-24010",
        "zigproxy-relay-4242-24010-abc",
        "zigproxy-relay-04242-24010-0000000000000abc",
        "zigproxy-relay-4242-24010-0000000000000ABC",
        "zigproxy-relay-4242-24010-0000000000000abc-1",
        "zigproxy-relay-mine",
        "Zigproxy-relay-1-2-0000000000000000",
        "zigproxy-relay-+1-2-0000000000000000",
    }) |name| try t.expectEqual(null, Rule.parse(name));
}

test "a rule is ours only if it is in every way what we make" {
    const listing =
        \\zigproxy-relay-10-24010-0000000000000001|Inbound|Allow|Any|TCP|24010|Any|Any|c:\tools\ZIGPROXY.exe
        \\zigproxy-relay-11-24011-0000000000000002|Inbound|Block|Any|TCP|24011|Any|Any|C:\Tools\zigproxy.exe
        \\zigproxy-relay-12-24012-0000000000000003|Inbound|Allow|Any|TCP|24012|Any|10.0.0.0/8|C:\Tools\zigproxy.exe
        \\zigproxy-relay-13-24013-0000000000000004|Inbound|Allow|Any|TCP|1|Any|Any|C:\Tools\zigproxy.exe
        \\zigproxy-relay-14-24014-0000000000000005|Inbound|Allow|Any|TCP|24014|Any|Any|C:\Windows\notepad.exe
        \\zigproxy-relay-15-24015-0000000000000006|Inbound|Allow|Private|TCP|24015|Any|Any|C:\Tools\zigproxy.exe
        \\zigproxy-relay-mine|Inbound|Allow|Any|TCP|1|Any|Any|C:\Tools\zigproxy.exe
        \\zigproxy-relay-16-24016-0000000000000007|Inbound|Allow|Any|TCP|24016|Any|Any|C:\Tools\zigproxy.exe|extra
        \\
    ;
    const found = try parseListing(std.testing.allocator, listing, "C:\\Tools\\zigproxy.exe");
    defer std.testing.allocator.free(found);
    try std.testing.expectEqual(6, found.len);
    try std.testing.expect(found[0].ours);
    for (found[1..]) |f| try std.testing.expect(!f.ours);
}

test "text is quoted for PowerShell whatever it holds" {
    var buf: [64]u8 = undefined;
    try std.testing.expectEqualStrings("'C:\\it''s ‘‘x’’'", try std.fmt.bufPrint(&buf, "{f}", .{quoted("C:\\it's ‘x’")}));
}

test "a script is handed over as UTF-16LE in base64, any error stopping it" {
    var s: Script = .{};
    s.print("exit {d}", .{3});
    var out: [Script.encoded_max]u8 = undefined;
    const encoded = s.encode(&out).?;
    var bytes: [1024]u8 align(2) = undefined;
    const n = try std.base64.standard.Decoder.calcSizeForSlice(encoded);
    try std.base64.standard.Decoder.decode(bytes[0..n], encoded);
    var text: [512]u8 = undefined;
    const len = try std.unicode.utf16LeToUtf8(&text, std.mem.bytesAsSlice(u16, bytes[0..n]));
    try std.testing.expectEqualStrings(Script.preamble ++ "exit 3", text[0..len]);
    var long: Script = .{};
    const too_much: [Script.capacity + 1]u8 = @splat('x');
    long.print("{s}", .{&too_much});
    try std.testing.expectEqual(null, long.encode(&out));
}

test "a script succeeds only by its own word: a handled miss is success, an error is not" {
    if (@import("builtin").os.tag != .windows) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const missing = "Get-NetFirewallRule -Name 'zigproxy-relay-0-0-0' -ErrorAction SilentlyContinue -ErrorVariable gone";

    // Handled: `$?` is false after the miss, but the script says it is done.
    var handled: Script = .{};
    handled.print("{s}\nif (-not ($gone -and $gone[0].CategoryInfo.Category -eq 'ObjectNotFound')) {{ exit 2 }}\n'fine'\nexit 0", .{missing});
    const out = try handled.output(gpa, io);
    defer gpa.free(out);
    try std.testing.expectEqualStrings("fine", std.mem.trim(u8, out, " \r\n"));

    // Not handled: the error stops the script, which fails.
    var failing: Script = .{};
    failing.print("Get-NetFirewallRule -Name 'zigproxy-relay-0-0-0'\n'not reached'\nexit 0", .{});
    try std.testing.expectError(error.PowerShellFailed, failing.output(gpa, io));
}
