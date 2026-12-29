# geom-arm64/mesh_aabb@0.0.0

Computes the axis-aligned bounding box `[min_x, min_y, min_z, max_x, max_y, max_z]` over `n_bytes` of packed `[f32; 3]` vertex positions using 4-way unrolled AArch64 NEON loads and independent `fmin`/`fmax` accumulators. Returns 1 for valid non-empty meshes and 0 without writing `aabb_out` when `n_bytes < 12` or `n_bytes % 12 != 0`.
