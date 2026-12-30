# geom-arm64/mesh_tangents_accum@0.0.0

Zeroes `tan_bitan_out` (`[f32; 6]` per vertex) and accumulates per-triangle Lengyel tangent/bitangent sums over packed positions, UVs, and `u32` triangle indices using AArch64 `fmsub` FMA and 128-bit/64-bit NEON vector accumulation. Fails closed by returning 1 if `n_indices` is not a multiple of 3 or any vertex index is out of bounds.

## wasm32

Zeroes `tan_bitan_out` (`[f32; 6]` per vertex) and accumulates per-triangle Lengyel tangent/bitangent sums, returning `0` on success or `1` on invalid/OOB indices.

- ABI: `(positions, uvs, indices, tan_bitan_out, n_verts, n_indices: i32) -> err: i32`.
