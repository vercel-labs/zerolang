const std = @import("std");

const description =
    \\zl-emu is a freestanding x86-64 user-mode emulator compiled to WebAssembly.
    \\It runs one zerolang program at a time: a raw leaf, or a static ELF64 image.
;
/// wasm32 with the MVP feature set and nothing newer: no sign extension, no bulk memory,
/// no SIMD, no atomics, no reference types, no multi-value. The CPU model is pinned so a
/// later change cannot quietly emit an instruction a baseline engine would reject.
const default_target: std.Target.Query = .{
    .cpu_arch = .wasm32,
    .os_tag = .freestanding,
    .cpu_model = .{ .explicit = &std.Target.wasm.cpu.mvp },
};

fn default_mode(b: *std.Build) std.builtin.Optimize {
    return switch (b.graph.release_mode) {
        .off => .small,
        .any => .small,
        .fast => .fast,
        .safe => .safe,
        .small => .small,
    };
}

pub fn build(b: *std.Build) void {
    var query: std.Target.Query = b.standardTargetOptionsQueryOnly(.{ .default_target = default_target });
    // `-Dtarget=wasm32-freestanding` from the command line replaces the default query,
    // so the MVP model is pinned here as well: whichever way the target is chosen, the
    // module is compiled for the baseline feature set.
    if (query.cpu_arch == .wasm32) query.cpu_model = .{ .explicit = &std.Target.wasm.cpu.mvp };
    const target = b.resolveTargetQuery(query);
    // `-Doptimize=ReleaseSmall` (and the other mode names) selects the mode; a plain
    // `zig build` builds the release-small module, which is what the size budget applies
    // to. `--release=...` also selects a mode.
    const optimize = b.option(
        std.builtin.Optimize,
        "optimize",
        "Prioritize performance, safety, or binary size",
    ) orelse default_mode(b);

    const module = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .strip = optimize != .debug,
    });

    const wasm = b.addExecutable(.{ .name = "zl-emu", .root_module = module });
    // A freestanding wasm module has no entry point: the host calls the exports.
    wasm.entry = .disabled;
    wasm.rdynamic = true;
    b.installArtifact(wasm);

    // The tests run on the host, not in wasm, so `zig build test` works on any machine.
    const test_module = b.createModule(.{
        .root_source_file = b.path("src/tests.zig"),
        .target = b.graph.host,
        .optimize = optimize,
    });
    const tests = b.addTest(.{ .root_module = test_module });
    const run_tests = b.addRunArtifact(tests);
    const test_step = b.step("test", "Run the unit tests");
    test_step.dependOn(&run_tests.step);

    // Reports the built module's size, raw and gzip, against the release budget.
    const size_step = b.step("size", "Report the wasm size, raw and gzip");
    const wasm_path = wasm.getEmittedBin();
    const report = b.addSystemCommand(&.{
        "sh",
        "-c",
        \\set -e
        \\file="$1"
        \\raw=$(wc -c < "$file")
        \\gz=$(gzip -9 -c "$file" | wc -c)
        \\printf 'zl-emu.wasm  raw %s B  gzip %s B\n' "$raw" "$gz"
        \\if [ "$raw" -gt 81920 ]; then printf 'over the 80 KiB raw budget\n'; exit 1; fi
        \\if [ "$gz" -gt 35840 ]; then printf 'over the 35 KiB gzip budget\n'; exit 1; fi
        ,
        "report-size",
    });
    report.addFileArg(wasm_path);
    size_step.dependOn(&report.step);
}
