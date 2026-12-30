# geom/mesh_lathe_profile

Revolves a 2D profile `(r_i, y_i)` (`2 <= n_pts <= 64`) around the Y-axis across `n_seg` (`3 <= n_seg <= 64`) angular segments using renormalized unit rotation stepping `(cos_step, sin_step)`, emitting `n_pts * n_seg` 3D vertices organized as `n_pts` rings of `n_seg` vertices (composable with `geom/mesh_loft_rings` via `deps.json`).

## Behavior

- `profile_in` (`n_pts * 8` bytes): `n_pts` pairs `[r, y]` (`f32`).
- `step_in` (8 bytes): `[cos_dtheta, sin_dtheta]` (`f32`), the per-segment rotation step.
- `verts_out` (`max_verts * 12` bytes): `n_pts * n_seg` `f32[3]` vertices where ring `p`, segment `s` sits at `verts_out[p * n_seg + s] = (r_p * c_s, y_p, -r_p * s_s)`.
- `n_pts`, `n_seg`, `max_verts` (`u32`): profile point count, angular segment count, output vertex capacity.
- Returns `0` on success, `1` if `n_pts` not in `[2, 64]`, `n_seg` not in `[3, 64]`, `n_pts * n_seg > max_verts`, or Wasm OOB/overlap.

## Determinism tier

Tier 2 (pinned-FP repeatability): pure scalar IEEE-754 `f32` rotation with per-step normalization agrees within `1e-5` across `x86_64`, `arm64`, and `wasm32`.
