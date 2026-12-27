# geom/mesh_aabb@0.0.0 proof card

- Code size: 197 bytes (57 instructions, 2 loops, 0 stack bytes), no `rodata.bin`.
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir` under both the legacy and IR catalog verifiers (0 shadow diffs).
- Oracle verification: matches scalar min/max bounding box bit-for-bit across empty, single-vertex, 5-vertex (4-wide SSE2 + scalar tail), and 65,536-vertex meshes.
- Measured speed (Linux x86-64 Xeon, 65,536 vertices, 40 randomized interleaved pairs, A/A calibration `1.0029×`, 95% CI `[0.9915, 1.0145]`): 3.46× faster than `clang -O3 -fno-math-errno` SSE2 C (95% CI `[3.37, 3.55]`) and 8.54× faster than `rustc -C opt-level=3` safe Rust (95% CI `[8.20, 8.89]`).
