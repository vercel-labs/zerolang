# geom/subdiv_loop_step

Evaluates exact Loop subdivision stencils for arbitrary valence `k` (`0..64`):
- `mode = 0` (interior even vertex, `k >= 3`): Warren's weight `beta = (k == 3) ? 3/16 : 3/(8*k)`, `v' = (1 - k*beta)*v + beta * sum(nbrs[0..k-1])`.
- `mode = 1` (boundary even vertex, `k >= 2`): `v' = 0.75 * v + 0.125 * (nbrs[0] + nbrs[1])`.
- `mode = 2` (interior odd edge point, `k >= 3`): `v' = 0.375 * (v + nbrs[0]) + 0.125 * (nbrs[1] + nbrs[2])` where `(v, nbrs[0])` are edge endpoints and `(nbrs[1], nbrs[2])` are opposite triangle vertices.
- `mode = 3` (boundary odd edge point, `k >= 1`): `v' = 0.5 * (v + nbrs[0])`.

## Behavior

- `v_in` (12 bytes): `[vx, vy, vz]` (`f32`).
- `nbrs_in` (`k * 12` bytes): `k` neighbor/stencil positions (`f32[3]`).
- `out` (12 bytes): output 3D position (`f32[3]`).
- `k` (`u32`, `0..64`), `mode` (`u32`, `0..3`).
- Returns `0` on success, `1` on invalid `mode > 3`, insufficient `k`, `k > 64`, or Wasm OOB.

## Determinism tier

Tier 2 (pinned-FP repeatability): pure scalar IEEE-754 `f32` arithmetic agrees within `1e-5` across `x86_64`, `arm64`, and `wasm32`.
