const std = @import("std");

pub fn build(b: *std.Build) void {
    // On Linux, the C library that comes with Zig: the programs then run on any distribution.
    const linux = @import("builtin").os.tag == .linux;
    const target = b.standardTargetOptions(.{ .default_target = if (linux) .{ .abi = .musl } else .{} });
    const optimize = b.standardOptimizeOption(.{});
    const strip = b.option(bool, "strip", "Leave out debug information");
    const httpz = b.dependency("httpz", .{ .target = target, .optimize = optimize }).module("httpz");

    const relay_mod = b.createModule(.{
        .root_source_file = b.path("src/main_relay.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .strip = strip,
    });
    relay_mod.addImport("httpz", httpz);
    relay_mod.addIncludePath(b.path("vendor/sqlite"));
    relay_mod.addCSourceFile(.{
        .file = b.path("vendor/sqlite/sqlite3.c"),
        // The "function" check reads the bytes just before a function, which OpenBSD doesn't allow: code there can only be run.
        .flags = &.{ "-fno-sanitize=function", "-DSQLITE_THREADSAFE=1", "-DSQLITE_OMIT_LOAD_EXTENSION", "-DSQLITE_DQS=0", "-DSQLITE_DEFAULT_MEMSTATUS=0" },
    });

    const relay = b.addExecutable(.{ .name = "codebridge-relay", .root_module = relay_mod });
    b.installArtifact(relay);

    const cli_mod = b.createModule(.{
        .root_source_file = b.path("src/main_cli.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .strip = strip,
    });
    cli_mod.addImport("httpz", httpz);
    const cli = b.addExecutable(.{ .name = "codebridge", .root_module = cli_mod });

    // The relay runs on OpenBSD, the CLI on users' computers, so each can be built alone.
    b.installArtifact(cli);
    b.step("relay", "Build only the relay").dependOn(&b.addInstallArtifact(relay, .{}).step);
    b.step("cli", "Build only the CLI").dependOn(&b.addInstallArtifact(cli, .{}).step);

    b.step("test-cli", "Run the CLI's unit tests").dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = cli_mod })).step);
    const test_step = b.step("test", "Run unit tests");
    for ([_]*std.Build.Module{ relay_mod, cli_mod }) |m| test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = m })).step);
}
