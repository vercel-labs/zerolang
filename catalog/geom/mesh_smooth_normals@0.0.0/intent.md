# geom/mesh_smooth_normals@0.0.0

## x86_64

Computes smooth area-weighted vertex normals over packed `[f32; 3]` positions and `u32` triangle indices using baseline SSE2 cross-product accumulation and 4-wide SIMD reciprocal-sqrt Newton-Raphson normalization. Refuses truncated index buffers (`n_indices % 3 != 0`) and out-of-bounds vertex indices (`>= n_verts`) by returning 1.

## arm64

Computes smooth area-weighted vertex normals over packed `[f32; 3]` positions and `u32` triangle indices using AArch64 `fmsub` FMA cross-product accumulation and 4-wide NEON IEEE-exact `fsqrt`/`fdiv` normalization. Fails closed by returning 1 if `n_indices` is not a multiple of 3 or any vertex index is out of bounds.
