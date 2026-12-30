# geom/mesh_bevel_vertex

Bevels a degree-`k` mesh vertex (`3 <= k <= 64`) by sliding `k` corner vertices along incident edges by factor `t` and emitting `k - 2` bevel cap fan triangles.

## Behavior

- `params_in` (16 bytes): `[vx, vy, vz, t]` (`f32`).
- `nbrs_in` (`k * 12` bytes): `k` CCW neighbor positions (`f32[3]`).
- `verts_out` (`k * 12` bytes): `k` beveled vertices `v + t * (nbr[i] - v)`.
- `indices_out` (`k * 12` bytes capacity; first `(k - 2) * 12` bytes written): `k - 2` fan triangles `(0, j, j + 1)` for `j = 1 .. k - 2`.
- `k` (`u32`, `3..64`): vertex valence. Returns `1` if `k < 3 || k > 64` (or Wasm OOB/overlap), `0` on success.

## Determinism tier

Tier 2 (pinned-FP repeatability): pure scalar IEEE-754 `f32` arithmetic agrees within `1e-6` across `x86_64`, `arm64`, and `wasm32`.
