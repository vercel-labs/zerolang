# Intent: render3d

## Purpose

Compose seven verified catalog routines with a small hand-authored x86-64 caller (`src/x86_64/caller.hex`) into a standalone Linux `W^X` ELF64 executable that raytraces a 32x32 4-SPP anti-aliased sphere over a checkered ground plane and sky gradient, tone-maps and sRGB-encodes the image, and writes a lossless PNG to stdout.

## Users

- Developers and agents verifying catalog composition (`rng/pcg32`, `rng/sample_disk`, `img/tonemap_aces`, `img/linear_to_srgb`, `img/write_png_stored`, `sys/write_all`, `sys/exit`) under `guest-exec`
- Regression tests confirming that catalog bytes remain unmodified and statically verified when linked with author code

## Behavior and priorities

1. Reuse verified catalog bundles verbatim (`validateBundleDir` and `verifyCatalogBundle` pass on all seven bundles) rather than re-authoring standard math, imaging, or syscall routines
2. Emit a valid 32x32 lossless RGB PNG to stdout under `guest-exec` with verified sky, lit sphere, and checkered ground contrast
3. Keep author code minimal and transparent (`src/x86_64/caller.hex`, 783 bytes, 194 instructions)

## Out of scope

- Arbitrary scene loading, command-line scene parameters, or multi-threaded rendering
- Committing a prebuilt ELF binary (the test harness composes the ELF in memory from `.hex` sources)

## Trade-offs

- Fixed 32x32 resolution keeps test execution fast under `guest-exec` while exercising every catalog routine end to end
- Static virtual addresses in `lib.ts` keep direct call offsets exact without a linker
