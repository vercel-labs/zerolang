# geom-arm64/mesh_tangents_accum@0.0.0 proof card

- Code size: 1728 bytes (432 instructions, 3 loops, 0 stack bytes), no `rodata.bin`.
- Static verification: passes `zero catalog validate --dir`, `zero catalog verify --dir`, and `qualifyCatalogBundle` (`linux-aarch64`, `darwin-aarch64`, `win32-aarch64`).
- Oracle verification: matches scalar Lengyel tangent/bitangent accumulation (`max_err=1.19e-7` end-to-end with `mesh_tangents_ortho`) and fails closed on truncated or out-of-bounds index buffers.
- Latency on Apple M1 (paired with `geom-arm64/mesh_tangents_ortho`, 65,536 vertices, 130,050 triangles, 40 randomized interleaved pairs, A/A calibration `1.0006×` CI95 `[0.9910, 1.0103]`): 1.15× faster than safe Rust (`rustc -C opt-level=3`, CI95 `[1.15, 1.15]`) and 1.46× faster than `clang -O3 -fno-math-errno` C (CI95 `[1.46, 1.46]`).
