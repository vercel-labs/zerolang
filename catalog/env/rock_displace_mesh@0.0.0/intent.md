# env/rock_displace_mesh

Procedural rock mesh generator: displaces `n_verts` 3D vertices radially using multi-octave 3D trilinear smoothstep value noise blended with ridged rock creases `(1 - |2n - 1|)^2` and vertical stratification scaling `y_scale`.

## Behavior

- `verts_in` (`n_verts * 12` bytes): input `[vx, vy, vz]` (`f32`) mesh vertices.
- `verts_out` (`n_verts * 12` bytes): displaced `[ox, oy, oz]` (`f32`) rock vertices.
- `params_in` (24 bytes): `[freq (f32 > 0), amp (f32), y_scale (f32 > 0), ridge_mix (f32 in [0, 1]), seed (u32), octaves (u32, 1..8)]`.
- `n_verts` (`u32`, `0..256`).
- Each octave hashes the 8 surrounding 3D integer lattice corners with exact 32-bit mixing `((cx * 0x165667b1 + cy * 0x27d4eb2f + cz * 0x6b2f3d57 + (seed + oct) * 0x55f7e771) ^ (>> 13)) * 0x4bf18311`, computes `r = 1 - |2 * val - 1|`, blends `val + ridge_mix * (r^2 - val)`, accumulates with lacunarity `2.0` / gain `0.5`, and outputs `(vx * scale, vy * scale * y_scale, vz * scale)` where `scale = 1 + amp * sum`.
- Returns `0` on success, `1` on invalid parameters or Wasm OOB.

## Determinism tier

Tier 2 (pinned-FP repeatability): pure scalar IEEE-754 `f32` arithmetic with bit-exact 32-bit lattice hashing agrees within `1e-5` across `x86_64`, `arm64`, and `wasm32`.
