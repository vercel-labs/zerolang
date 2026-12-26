# geom-arm64/mesh_smooth_normals@0.0.0 proof card

- Code size: 1608 bytes (402 instructions, 5 loops, 0 stack bytes), no `rodata.bin`.
- Static verification: passes `zero catalog validate --dir`, `zero catalog verify --dir`, and `qualifyCatalogBundle` (`linux-aarch64`, `darwin-aarch64`, `win32-aarch64`).
- Oracle verification: matches scalar area-weighted smooth normals across single triangles, shared-edge quads, orphan zero-normal vertices, and randomized meshes (`max_err=1.19e-7`), and refuses truncated or out-of-bounds index buffers.
- Latency on Apple M1 (65,536 vertices, 130,050 triangles, 40 randomized interleaved pairs, A/A calibration `1.0006×` CI95 `[0.9910, 1.0103]`): 1.44× faster than safe Rust (`rustc -C opt-level=3`, CI95 `[1.44, 1.44]`) and 1.54× faster than `clang -O3 -fno-math-errno` C (CI95 `[1.53, 1.54]`).
