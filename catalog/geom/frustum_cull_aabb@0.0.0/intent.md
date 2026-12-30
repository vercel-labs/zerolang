# geom/frustum_cull_aabb@0.0.0

Tests an axis-aligned bounding box `aabb` (`[min_x, min_y, min_z, max_x, max_y, max_z]`, 24 bytes) against 6 inward-facing frustum planes (`[nx, ny, nz, d]` x 6, 96 bytes). Returns `0` (outside), `1` (intersecting), or `2` (fully inside) with pinned IEEE-754 f32 agreement across x86-64, arm64, and wasm32.
