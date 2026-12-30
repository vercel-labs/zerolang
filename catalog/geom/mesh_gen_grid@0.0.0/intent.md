# geom/mesh_gen_grid

Generates a regular `(nx + 1) x (nz + 1)` planar XZ grid mesh centered at the origin (`y = 0`), triangulated into `2 * nx * nz` CCW `+Y`-facing triangles.

## Behavior

- `params_in` (16 bytes): `[sx (f32), sz (f32), nx (u32), nz (u32)]`.
- `verts_out` (`max_verts * 12` bytes): `(nx + 1) * (nz + 1)` vertices `f32[3]` at `x = sx * (ix/nx - 0.5)`, `y = 0.0`, `z = sz * (iz/nz - 0.5)`.
- `indices_out` (`max_tris * 12` bytes): `2 * nx * nz` triangles per quad `(v00, v01, v11), (v00, v11, v10)`.
- `max_verts`, `max_tris` (`u32`): output capacities.
- Returns `0` on success, `1` if `nx` or `nz` is outside `[1, 64]`, if required vertices/triangles exceed capacities, or on Wasm OOB/overlap.

## Determinism tier

Tier 2 (pinned-FP repeatability): pure scalar IEEE-754 `f32` arithmetic and exact integer indices agree within `1e-6` across `x86_64`, `arm64`, and `wasm32`.
