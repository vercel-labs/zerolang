# geom/mesh_smooth_normals@0.0.0 proof card

- Code size: 804 bytes (216 instructions, 5 loops, 16 stack bytes), no `rodata.bin`.
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: matches scalar area-weighted smooth normals across single triangles, shared-edge quads, orphan zero-normal vertices, and 65,536-vertex meshes (max error `2.38e-7`), and refuses truncated or out-of-bounds index buffers by returning `1`.
- Measured speed (Linux x86-64 Xeon, 65,536 vertices / 130,050 triangles, 40 randomized interleaved pairs, A/A calibration `1.0029×`, 95% CI `[0.9915, 1.0145]`): 1.12× faster than `clang -O3 -fno-math-errno` C (95% CI `[1.10, 1.13]`) and 1.12× faster than `rustc -C opt-level=3` safe Rust (95% CI `[1.10, 1.13]`).
