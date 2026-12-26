# geom/mesh_aabb@0.0.0

Computes the axis-aligned bounding box `[min_x, min_y, min_z, max_x, max_y, max_z]` over `n_verts` packed `[f32; 3]` vertex positions using 4-way unrolled baseline SSE2 loads and independent min/max accumulators. Returns 1 for non-empty meshes and 0 without writing `aabb_out` when `n_verts == 0`.
