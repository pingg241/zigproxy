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
    const app = b.createModule(.{
        .root_source_file = b.path("src/app/main.zig"),
        .target = target,
        .optimize = optimize,
        .imports = app_imports,
    });
    const exe = b.addExecutable(.{ .name = "zigproxy", .root_module = app });
    b.installArtifact(exe);

    // Test doubles: echo server and mock proxies.
    const mock = b.createModule(.{ .root_source_file = b.path("src/testing/mock.zig"), .target = target });
    // The application in Linux end-to-end tests, and where to find it.
    const e2e_client = b.addExecutable(.{ .name = "e2e-client", .root_module = b.createModule(.{
        .root_source_file = b.path("src/testing/e2e_client.zig"),
        .target = target,
        .optimize = optimize,
    }) });
    const e2e_options = b.addOptions();
    e2e_options.addOptionPath("client", e2e_client.getEmittedBin());

    // Every suite is its own test binary and its own step, so a crash in one
    // cannot hide the results of the others: `zig build test` runs them all
    // and reports each failure separately.
    const suites = [_]struct { name: []const u8, root: []const u8, imports: []const std.Build.Module.Import, os: ?std.Target.Os.Tag = null }{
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
        .{ .name = "ebpf", .root = "src/platform/linux/ebpf.zig", .imports = &.{}, .os = .linux },
        .{ .name = "dns-sniffer", .root = "src/platform/linux/dns_sniffer.zig", .imports = &.{.{ .name = "core", .module = core }}, .os = .linux },
        .{ .name = "nat", .root = "src/platform/windows/Nat.zig", .imports = &.{.{ .name = "core", .module = core }} },
        .{ .name = "reflector", .root = "src/platform/windows/Reflector.zig", .imports = &.{.{ .name = "core", .module = core }} },
        .{ .name = "linux", .root = "src/platform/root.zig", .imports = platform_imports, .os = .linux },
        .{ .name = "app", .root = "src/app/main.zig", .imports = app_imports },
        .{ .name = "e2e-linux", .root = "src/platform/linux_e2e_test.zig", .imports = &.{
            .{ .name = "core", .module = core },
            .{ .name = "engine", .module = engine },
            .{ .name = "mock", .module = mock },
            .{ .name = "e2e", .module = e2e_options.createModule() },
        }, .os = .linux },
    };
    const test_all = b.step("test", "Run every test suite");
    // Compiles everything without running it: the gate for targets this
    // machine cannot execute (macOS from Linux, for one).
    const check = b.step("check", "Compile every artifact and test suite");
    for (suites) |s| {
        if (s.os) |os| if (target.result.os.tag != os) continue;
        const t = b.addTest(.{
            .name = s.name,
            .root_module = b.createModule(.{
                .root_source_file = b.path(s.root),
                .target = target,
                .optimize = optimize,
                .imports = s.imports,
            }),
        });
        const run = b.addRunArtifact(t);
        const step = b.step(b.fmt("test-{s}", .{s.name}), b.fmt("Run the {s} tests", .{s.name}));
        step.dependOn(&run.step);
        test_all.dependOn(&run.step);
        check.dependOn(&t.step);
    }
    check.dependOn(&exe.step);
}

const zon_version = @import("build.zig.zon").version;
