# geom-arm64/mesh_smooth_normals@0.0.0

Computes smooth area-weighted vertex normals over packed `[f32; 3]` positions and `u32` triangle indices using AArch64 `fmsub` FMA cross-product accumulation and 4-wide NEON IEEE-exact `fsqrt`/`fdiv` normalization. Fails closed by returning 1 if `n_indices` is not a multiple of 3 or any vertex index is out of bounds.
