# bevy-mesh-load

Bevy-style CPU asset-load mesh processing demo comparing verified zerolang catalog kernels against safe Rust (`rustc -C opt-level=3`, mirroring `bevy_mesh::Mesh::{compute_aabb, compute_smooth_normals}` and Lengyel Gram-Schmidt tangents) and best C (`clang -O3 -fno-math-errno`).

## Verified catalog kernels

The harness loads any present catalog kernels under `--root/catalog/` for the host architecture and falls back to the Rust baseline for kernels not checked into the tree.

| Kernel | x86-64 SSE2 (`zerolang-simd-v1`) | arm64 NEON (`zerolang-neon-arm64-v1`) |
| --- | --- | --- |
| Mesh AABB bounds | `geom/mesh_aabb@0.0.0` (197 B, 0 stack) | `geom-arm64/mesh_aabb@0.0.0` (340 B, 0 stack) |
| Smooth vertex normals | `geom/mesh_smooth_normals@0.0.0` (804 B, 16 stack) | `geom-arm64/mesh_smooth_normals@0.0.0` (1,608 B, 0 stack) |
| Tangent accumulation | optional (`geom/mesh_tangents_accum@0.0.0`) | `geom-arm64/mesh_tangents_accum@0.0.0` (1,728 B, 0 stack) |
| Tangent orthogonalization | optional (`geom/mesh_tangents_ortho@0.0.0`) | `geom-arm64/mesh_tangents_ortho@0.0.0` (608 B, 0 stack) |

Total unchanged catalog bytes for the full arm64 NEON pipeline: 4,284 bytes (0 stack bytes across all four kernels).

## Hostile-asset safety

The `--safety` mode verifies fail-closed rejection on untrusted asset payloads with zero panics and zero out-of-bounds reads or writes:

- 5 corrupt LZ4 block payloads (truncated literal length, literal past source end, zero match offset, out-of-bounds match offset, match past output capacity)
- 4 corrupt BC1 (DXT1) texture payloads (truncated block, non-multiple-of-4 dimensions, short block stream, oversized dimensions)
- 7 corrupt mesh index and span payloads (out-of-bounds index `== n_verts`, `0xffffffff` sentinel index, truncated non-multiple-of-3 index stream, empty positions with non-empty indices) refused fail-closed
- End-to-end valid asset load checking exact finite AABB parity (`0.0` max error) and finite `<= 1e-5` max error on smooth normals and orthogonalized tangents against both Rust and C (failing closed on `NaN` or `Inf`)

## Running

```sh
clang -O3 -fno-math-errno -c examples/bevy-mesh-load/bevy_mesh_c.c -o /tmp/bevy_mesh_c.o
ar rcs /tmp/libbevy_mesh_c.a /tmp/bevy_mesh_c.o
rustc -C opt-level=3 examples/bevy-mesh-load/bevy_mesh_bench.rs -L /tmp -l static=bevy_mesh_c -l m -o /tmp/bevy_mesh_bench
/tmp/bevy_mesh_bench --root . --safety --bench
```

## Measured results

Paired A/A-calibrated benchmarks on a 256×256 grid mesh (65,536 vertices, 130,050 triangles, 40 randomized interleaved pairs):

- Linux x86-64 (Xeon, SSE2, A/A calibration `1.0029×`, 95% CI `[0.9915, 1.0145]`):
  - `mesh_aabb`: 3.46× faster than `clang -O3` C (95% CI `[3.37, 3.55]`), 8.54× faster than Bevy Rust (95% CI `[8.20, 8.89]`)
  - `mesh_smooth_normals`: 1.12× faster than `clang -O3` C and Bevy Rust (95% CI `[1.10, 1.13]`)
  - Combined `bevy_load_pipeline`: 1.09× faster than Bevy Rust (95% CI `[1.08, 1.11]`), 1.13× faster than `clang -O3` C (95% CI `[1.11, 1.14]`)
- Apple Silicon arm64 (Apple M1, NEON, quiet window, A/A calibration `1.0006×`, 95% CI `[0.9910, 1.0103]`):
  - `mesh_aabb`: 1.28× faster than `clang -O3` NEON C (95% CI `[1.27, 1.28]`), 2.51× faster than Bevy Rust (95% CI `[2.51, 2.52]`)
  - `mesh_smooth_normals`: 1.44× faster than Bevy Rust (95% CI `[1.44, 1.44]`), 1.54× faster than `clang -O3` C (95% CI `[1.53, 1.54]`)
  - `mesh_tangents`: 1.15× faster than Bevy Rust (95% CI `[1.15, 1.15]`), 1.46× faster than `clang -O3` C (95% CI `[1.46, 1.46]`)
  - Combined `bevy_load_pipeline`: 1.28× faster than Bevy Rust (95% CI `[1.28, 1.28]`), 1.48× faster than `clang -O3` C (95% CI `[1.48, 1.48]`)
