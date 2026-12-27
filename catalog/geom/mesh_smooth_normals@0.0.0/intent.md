# geom/mesh_smooth_normals@0.0.0

Computes smooth area-weighted vertex normals over packed `[f32; 3]` positions and `u32` triangle indices using baseline SSE2 cross-product accumulation and 4-wide SIMD reciprocal-sqrt Newton-Raphson normalization. Refuses truncated index buffers (`n_indices % 3 != 0`) and out-of-bounds vertex indices (`>= n_verts`) by returning 1.
