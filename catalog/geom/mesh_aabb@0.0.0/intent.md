# geom/mesh_aabb@0.0.0

## x86_64

Computes the axis-aligned bounding box `[min_x, min_y, min_z, max_x, max_y, max_z]` over `n_verts` packed `[f32; 3]` vertex positions using 4-way unrolled baseline SSE2 loads and independent min/max accumulators. Returns 1 for non-empty meshes and 0 without writing `aabb_out` when `n_verts == 0`.

## arm64

Computes the axis-aligned bounding box `[min_x, min_y, min_z, max_x, max_y, max_z]` over `n_bytes` of packed `[f32; 3]` vertex positions using 4-way unrolled AArch64 NEON loads and independent `fmin`/`fmax` accumulators. Returns 1 for valid non-empty meshes and 0 without writing `aabb_out` when `n_bytes < 12` or `n_bytes % 12 != 0`.

## wasm32

Computes `[min_x, min_y, min_z, max_x, max_y, max_z]` over `n_verts` (`<= 340`) packed `[f32; 3]` positions, returning `1` for non-empty meshes else `0`.

- ABI: `(positions, n_verts, aabb_out: i32) -> ok: i32`.
