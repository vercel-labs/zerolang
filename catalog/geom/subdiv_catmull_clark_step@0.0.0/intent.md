# geom/subdiv_catmull_clark_step

Evaluates exact Catmull-Clark subdivision stencils for arbitrary n-gon faces and arbitrary vertex valence (`k <= 64`):
- `mode = 0` (face point, `k >= 3`): `F = (1 / k) * sum_{i=0}^{k-1} pts[i]`.
- `mode = 1` (interior edge point, `k >= 3`): `E = 0.25 * (v + pts[0] + pts[1] + pts[2])` where `(v, pts[0])` are edge endpoints and `(pts[1], pts[2])` are adjacent face points.
- `mode = 2` (boundary edge point, `k >= 1`): `E = 0.5 * (v + pts[0])`.
- `mode = 3` (interior vertex update, even `k = 2*n >= 6`): `pts[0..n-1]` are incident face points `F_i` and `pts[n..2n-1]` are incident edge midpoints `R_i`; `V' = (F_avg + 2*R_avg + (n - 3)*v) / n`.
- `mode = 4` (boundary/crease vertex update, `k >= 2`): `V' = 0.75 * v + 0.125 * (pts[0] + pts[1])`.

## Behavior

- `v_in` (12 bytes): `[vx, vy, vz]` (`f32`).
- `pts_in` (`k * 12` bytes): `k` stencil points (`f32[3]`).
- `out` (12 bytes): output 3D position (`f32[3]`).
- `k` (`u32`, `0..64`), `mode` (`u32`, `0..4`).
- Returns `0` on success, `1` on invalid `mode > 4`, invalid/odd `k`, `k > 64`, or Wasm OOB.

## Determinism tier

Tier 2 (pinned-FP repeatability): pure scalar IEEE-754 `f32` arithmetic agrees within `1e-5` across `x86_64`, `arm64`, and `wasm32`.
