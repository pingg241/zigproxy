const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // Layers, each importing only the ones below it:
    //   core   rules, configuration, DNS learning (no I/O)
    //   proto  proxy handshakes over any reader/writer
    const core = b.addModule("core", .{ .root_source_file = b.path("src/core/root.zig"), .target = target });
    const proto = b.addModule("proto", .{
        .root_source_file = b.path("src/proto/root.zig"),
        .target = target,
        .imports = &.{.{ .name = "core", .module = core }},
    });

    // Every suite is its own test binary and its own step, so a crash in one
    // cannot hide the results of the others: `zig build test` runs them all
    // and reports each failure separately.
    const suites = [_]struct { name: []const u8, root: []const u8, imports: []const std.Build.Module.Import }{
        .{ .name = "glob", .root = "src/core/glob.zig", .imports = &.{} },
        .{ .name = "pattern", .root = "src/core/pattern.zig", .imports = &.{} },
        .{ .name = "rule", .root = "src/core/rule.zig", .imports = &.{} },
        .{ .name = "config", .root = "src/core/Config.zig", .imports = &.{} },
        .{ .name = "dns", .root = "src/core/dns.zig", .imports = &.{} },
        .{ .name = "proto", .root = "src/proto/root.zig", .imports = &.{.{ .name = "core", .module = core }} },
    };
    const test_all = b.step("test", "Run every test suite");
    // Compiles everything without running it: the gate for targets this
    // machine cannot execute (macOS from Linux, for one).
    const check = b.step("check", "Compile every artifact and test suite");
    for (suites) |s| {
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
    _ = proto;
}
