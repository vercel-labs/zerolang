# geom-arm64/mesh_tangents_ortho@0.0.0

Gram-Schmidt orthogonalizes accumulated per-vertex tangent/bitangent pairs (`[f32; 6]`) against unit vertex normals (`[f32; 3]`), writing unit `[tx, ty, tz, sign]` Mikktspace-convention tangents (`[f32; 4]`) using 4-wide AArch64 NEON vector math (`fmul`, `fmla`, `fmls`, `fsqrt`, `fdiv`, `bsl`) with zero per-load guard branches.

## wasm32

Gram-Schmidt orthogonalizes per-vertex `[f32; 6]` tangent/bitangent pairs against unit vertex normals, writing Mikktspace `[tx, ty, tz, sign]` tangents.

- ABI: `(normals, tan_bitan, tangents_out, n_verts: i32) -> err: i32`.
