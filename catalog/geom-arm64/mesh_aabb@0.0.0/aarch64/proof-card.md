# geom-arm64/mesh_aabb@0.0.0 proof card

- Code size: 340 bytes (85 instructions, 2 loops, 0 stack bytes), no `rodata.bin`.
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir` under both the legacy and IR catalog verifiers (0 shadow diffs).
- Oracle verification: matches scalar min/max bounding box bit-for-bit across empty, single-vertex, 5-vertex (4-wide NEON + scalar tail), truncated-span refusal, and 65,536-vertex meshes.
- Measured speed (Apple Silicon M1 arm64, quiet window, 65,536 vertices, 40 randomized interleaved pairs, A/A calibration `1.0006×`, 95% CI `[0.9918, 1.0095]`): 1.27× faster than `clang -O3 -fno-math-errno` NEON `vld3q_f32` C (95% CI `[1.27, 1.28]`) and 2.50× faster than `rustc -C opt-level=3` safe Rust (95% CI `[2.49, 2.52]`).
