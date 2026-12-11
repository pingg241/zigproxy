const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // Layers, each importing only the ones below it:
    //   core    rules, configuration, DNS learning (no I/O)
    //   proto   proxy handshakes over any reader/writer
    //   engine  the relay: accepting, deciding, dialing, pumping
    //   platform  per-OS interception feeding the relay
    const core = b.addModule("core", .{ .root_source_file = b.path("src/core/root.zig"), .target = target });
    const proto = b.addModule("proto", .{
        .root_source_file = b.path("src/proto/root.zig"),
        .target = target,
        .imports = &.{.{ .name = "core", .module = core }},
    });
    const engine_imports: []const std.Build.Module.Import = &.{
        .{ .name = "core", .module = core },
        .{ .name = "proto", .module = proto },
    };
    const engine = b.addModule("engine", .{
        .root_source_file = b.path("src/engine/root.zig"),
        .target = target,
        .imports = engine_imports,
    });
    const platform_imports: []const std.Build.Module.Import = &.{
        .{ .name = "core", .module = core },
        .{ .name = "engine", .module = engine },
    };
    const platform = b.addModule("platform", .{
        .root_source_file = b.path("src/platform/root.zig"),
        .target = target,
        .imports = platform_imports,
    });
    // The program: command line, signals, and wiring the layers together.
    const build_options = b.addOptions();
    build_options.addOption([]const u8, "version", zon_version);
    const app_imports: []const std.Build.Module.Import = &.{
        .{ .name = "core", .module = core },
        .{ .name = "engine", .module = engine },
        .{ .name = "platform", .module = platform },
        .{ .name = "options", .module = build_options.createModule() },
    };
    const strip = b.option(bool, "strip", "Omit debug information from the release executables");
    const app = b.createModule(.{
        .root_source_file = b.path("src/app/main.zig"),
        .target = target,
        .optimize = optimize,
        .strip = strip,
        .imports = app_imports,
    });
    const exe = b.addExecutable(.{ .name = "zigproxy", .root_module = app });
    b.installArtifact(exe);

    // The control interface on its own, for tests that drive it in-process.
    const control = b.createModule(.{
        .root_source_file = b.path("src/app/control.zig"),
        .target = target,
        .imports = app_imports,
    });
    // The desktop app: an unprivileged window that drives zigproxy through
    // the control interface. On Windows it uses GDI; on Linux (glibc) it
    // links the system's X11, cairo and pango, which need their development
    // packages to build.
    // Test builds only: the Linux window lists every text it drew, and where,
    // in $ZIGPROXY_APP_DUMP so a script can click buttons by their labels.
    // Off by default and in every shipped build, since that text can hold
    // proxy addresses and connection details.
    const ui_dump = b.option(bool, "ui-dump", "Test builds only: let the Linux desktop app list what it drew in $ZIGPROXY_APP_DUMP") orelse false;
    const desktop_options = b.addOptions();
    desktop_options.addOption(bool, "ui_dump", ui_dump);
    const desktop_imports: []const std.Build.Module.Import = &.{
        .{ .name = "core", .module = core },
        .{ .name = "desktop_options", .module = desktop_options.createModule() },
    };
    const desktop_os = switch (target.result.os.tag) {
        .windows => true,
        .linux => target.result.abi.isGnu(),
        else => false,
    };
    const want_desktop = b.option(bool, "desktop", "Build the desktop app (default: on for Windows and glibc Linux)") orelse desktop_os;
    const desktop_module = b.createModule(.{
        .root_source_file = b.path("src/desktop/main.zig"),
        .target = target,
        .optimize = optimize,
        .strip = strip,
        .imports = desktop_imports,
        .link_libc = target.result.os.tag == .linux,
    });
    if (target.result.os.tag == .linux) {
        for ([_][]const u8{ "X11", "cairo", "pangocairo-1.0", "pango-1.0", "gobject-2.0", "glib-2.0", "fontconfig" }) |lib|
            desktop_module.linkSystemLibrary(lib, .{});
    }
    const desktop = b.addExecutable(.{ .name = "zigproxy-app", .root_module = desktop_module });
    if (target.result.os.tag == .windows) desktop.subsystem = .windows;

    // Windows needs WinDivert beside the program at run time. Given its
    // directory, it is installed there, and the Windows end-to-end suite
    // (which needs it) is built.
    const windivert = b.option([]const u8, "windivert", "Directory holding WinDivert.dll and WinDivert64.sys (Windows)");
    const windivert_files = [_][]const u8{ "WinDivert.dll", "WinDivert64.sys" };
    const is_windows = target.result.os.tag == .windows;
    if (windivert) |dir| if (is_windows) for (windivert_files) |name| {
        b.getInstallStep().dependOn(&b.addInstallBinFile(.{ .cwd_relative = b.pathJoin(&.{ dir, name }) }, name).step);
    };

    // Test doubles: echo server and mock proxies.
    const mock = b.createModule(.{ .root_source_file = b.path("src/testing/mock.zig"), .target = target });
    // The application in end-to-end tests, and where to find it.
    const e2e_client = b.addExecutable(.{ .name = "e2e-client", .root_module = b.createModule(.{
        .root_source_file = b.path("src/testing/e2e_client.zig"),
        .target = target,
        .optimize = optimize,
    }) });
    const e2e_options = b.addOptions();
    e2e_options.addOptionPath("client", e2e_client.getEmittedBin());
    // The program itself, for tests that run (and crash) it.
    e2e_options.addOptionPath("program", exe.getEmittedBin());
    // Without root or administrator the end-to-end tests skip; CI, which
    // claims to verify interception, sets this so they fail instead.
    e2e_options.addOption(bool, "required", b.option(bool, "e2e-required", "End-to-end tests fail, not skip, without privileges") orelse false);

    // Every suite is its own test binary and its own step, so a crash in one
    // cannot hide the results of the others: `zig build test` runs them all
    // and reports each failure separately.
    const Suite = struct {
        name: []const u8,
        root: []const u8,
        imports: []const std.Build.Module.Import,
        os: ?std.Target.Os.Tag = null,
        /// Real interception: Linux, or Windows given WinDivert.
        e2e: bool = false,
    };
    const suites = [_]Suite{
        .{ .name = "glob", .root = "src/core/glob.zig", .imports = &.{} },
        .{ .name = "pattern", .root = "src/core/pattern.zig", .imports = &.{} },
        .{ .name = "rule", .root = "src/core/rule.zig", .imports = &.{} },
        .{ .name = "config", .root = "src/core/Config.zig", .imports = &.{} },
        .{ .name = "dns", .root = "src/core/dns.zig", .imports = &.{} },
        .{ .name = "ip", .root = "src/core/ip.zig", .imports = &.{} },
        .{ .name = "proto", .root = "src/proto/root.zig", .imports = &.{.{ .name = "core", .module = core }} },
        .{ .name = "engine", .root = "src/engine/root.zig", .imports = engine_imports },
        .{ .name = "relay", .root = "src/engine/relay_test.zig", .imports = &.{
            .{ .name = "core", .module = core },
            .{ .name = "proto", .module = proto },
            .{ .name = "mock", .module = mock },
        } },
        .{ .name = "udp", .root = "src/engine/udp_test.zig", .imports = &.{
            .{ .name = "core", .module = core },
            .{ .name = "proto", .module = proto },
            .{ .name = "mock", .module = mock },
        } },
        .{ .name = "ebpf", .root = "src/platform/linux/ebpf.zig", .imports = &.{}, .os = .linux },
        .{ .name = "dns-sniffer", .root = "src/platform/linux/dns_sniffer.zig", .imports = &.{.{ .name = "core", .module = core }}, .os = .linux },
        .{ .name = "nat", .root = "src/platform/windows/Nat.zig", .imports = &.{.{ .name = "core", .module = core }} },
        .{ .name = "reflector", .root = "src/platform/windows/Reflector.zig", .imports = &.{.{ .name = "core", .module = core }} },
        .{ .name = "connects", .root = "src/platform/windows/Connects.zig", .imports = &.{.{ .name = "core", .module = core }} },
        .{ .name = "owners", .root = "src/platform/windows/owners.zig", .imports = &.{.{ .name = "core", .module = core }}, .os = .windows },
        .{ .name = "firewall", .root = "src/platform/windows/firewall.zig", .imports = &.{.{ .name = "core", .module = core }} },
        .{ .name = "datagrams", .root = "src/platform/windows/udp.zig", .imports = &.{.{ .name = "core", .module = core }} },
        .{ .name = "pf", .root = "src/platform/macos/pf.zig", .imports = &.{} },
        .{ .name = "procs", .root = "src/platform/macos/procs.zig", .imports = &.{} },
        .{ .name = "linux", .root = "src/platform/root.zig", .imports = platform_imports, .os = .linux },
        .{ .name = "macos", .root = "src/platform/root.zig", .imports = platform_imports, .os = .macos },
        .{ .name = "app", .root = "src/app/main.zig", .imports = app_imports },
        .{ .name = "control", .root = "src/app/control.zig", .imports = app_imports },
        .{ .name = "desktop-ui", .root = "src/desktop/ui.zig", .imports = &.{} },
        .{ .name = "desktop-fonts", .root = "src/desktop/fonts.zig", .imports = &.{} },
        .{ .name = "desktop-config", .root = "src/desktop/Doc.zig", .imports = desktop_imports },
        .{ .name = "desktop-client", .root = "src/desktop/Client.zig", .imports = &.{} },
        .{ .name = "desktop-flow", .root = "src/desktop/flow_test.zig", .imports = &.{
            .{ .name = "core", .module = core },
            .{ .name = "engine", .module = engine },
            .{ .name = "control", .module = control },
        } },
        .{ .name = "desktop-windows", .root = "src/desktop/win32.zig", .imports = desktop_imports, .os = .windows },
        .{ .name = "desktop-linux", .root = "src/desktop/x11.zig", .imports = desktop_imports, .os = .linux },
        .{ .name = "e2e", .root = "src/platform/e2e_test.zig", .imports = &.{
            .{ .name = "core", .module = core },
            .{ .name = "engine", .module = engine },
            .{ .name = "mock", .module = mock },
            .{ .name = "e2e", .module = e2e_options.createModule() },
        }, .e2e = true },
    };
    const test_all = b.step("test", "Run every test suite");
    // Compiles everything without running it: the gate for targets this
    // machine cannot execute (macOS from Linux, for one).
    const check = b.step("check", "Compile every artifact and test suite");
    for (suites) |s| {
        if (s.os) |os| if (target.result.os.tag != os) continue;
        if (s.e2e and !(target.result.os.tag == .linux or (is_windows and windivert != null))) continue;
        const t = b.addTest(.{
            .name = s.name,
            .root_module = b.createModule(.{
                .root_source_file = b.path(s.root),
                .target = target,
                .optimize = optimize,
                .imports = s.imports,
            }),
        });
        const run = if (s.e2e and is_windows) run: {
            // WinDivert is loaded from the program's own directory: run a
            // copy with it alongside.
            const files = b.addWriteFiles();
            const copy = files.addCopyFile(t.getEmittedBin(), b.fmt("{s}.exe", .{s.name}));
            for (windivert_files) |name| _ = files.addCopyFile(.{ .cwd_relative = b.pathJoin(&.{ windivert.?, name }) }, name);
            // The program itself, for tests that run (and kill) it.
            _ = files.addCopyFile(exe.getEmittedBin(), "zigproxy.exe");
            const cmd = std.Build.Step.Run.create(b, b.fmt("run {s}", .{s.name}));
            cmd.addFileArg(copy);
            break :run &cmd.step;
        } else &b.addRunArtifact(t).step;
        const step = b.step(b.fmt("test-{s}", .{s.name}), b.fmt("Run the {s} tests", .{s.name}));
        step.dependOn(run);
        test_all.dependOn(run);
        check.dependOn(&t.step);
    }
    check.dependOn(&exe.step);
    if (want_desktop and desktop_os) {
        b.installArtifact(desktop);
        check.dependOn(&desktop.step);
        if (target.result.os.tag == .linux) {
            b.getInstallStep().dependOn(&b.addInstallFile(b.path("dist/linux/zigproxy.desktop"), "share/applications/zigproxy.desktop").step);
        }
    }

    // Benchmarks: the real program, intercepting a client process that
    // runs workloads against servers in the benchmark (see src/bench).
    const bench_client = b.addExecutable(.{ .name = "zigproxy-bench-client", .root_module = b.createModule(.{
        .root_source_file = b.path("src/bench/client.zig"),
        .target = target,
        .optimize = optimize,
    }) });
    const bench_options = b.addOptions();
    if (is_windows and windivert != null) {
        // zigproxy loads WinDivert from its own directory, and picks the
        // client by its executable name.
        const files = b.addWriteFiles();
        bench_options.addOptionPath("program", files.addCopyFile(exe.getEmittedBin(), "zigproxy.exe"));
        for (windivert_files) |name| _ = files.addCopyFile(.{ .cwd_relative = b.pathJoin(&.{ windivert.?, name }) }, name);
        bench_options.addOptionPath("client", files.addCopyFile(bench_client.getEmittedBin(), "zigproxy-bench-client.exe"));
    } else {
        bench_options.addOptionPath("program", exe.getEmittedBin());
        bench_options.addOptionPath("client", bench_client.getEmittedBin());
    }
    const bench = b.addExecutable(.{ .name = "zigproxy-bench", .root_module = b.createModule(.{
        .root_source_file = b.path("src/bench/main.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "mock", .module = mock },
            .{ .name = "bench", .module = bench_options.createModule() },
        },
    }) });
    const bench_run = b.addRunArtifact(bench);
    if (b.option(bool, "bench-quick", "Benchmark with smaller transfers and fewer connections") orelse false) bench_run.addArg("--quick");
    if (b.option(u32, "bench-reps", "Runs of each benchmark workload (default 3)")) |n| bench_run.addArgs(&.{ "--reps", b.fmt("{d}", .{n}) });
    b.step("bench", "Measure throughput, latency and zigproxy's CPU and memory (needs root or administrator)").dependOn(&bench_run.step);
    check.dependOn(&bench.step);
    check.dependOn(&bench_client.step);
}

const zon_version = @import("build.zig.zon").version;
