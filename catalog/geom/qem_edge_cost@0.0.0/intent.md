# geom/qem_edge_cost

Computes the optimal Garland-Heckbert edge contraction target `(opt_x, opt_y, opt_z)` and quadric error `err = max(0, v^T (Q1 + Q2) v)` from two vertex quadrics `Q1, Q2` (each accumulated by `geom/qem_quadric_accum`) and edge endpoints `(v1, v2)`.

## Behavior

- `q1_in` (40 bytes): 10 symmetric `f32` coefficients `[q00, q01, q02, q03, q11, q12, q13, q22, q23, q33]`.
- `q2_in` (40 bytes): second vertex quadric.
- `ends_in` (24 bytes): `[v1x, v1y, v1z, v2x, v2y, v2z]` (`f32`).
- `out` (16 bytes): `[opt_x, opt_y, opt_z, error]` (`f32`).
- Forms `Q = Q1 + Q2` and solves the symmetric `3×3` normal equations via exact cofactor Cramer's rule when `|det(A)| > 1e-6`; otherwise evaluates `v^T Q v` at `v1`, `v2`, and `0.5 * (v1 + v2)` and selects the minimum-error point.
- Returns `0` on success (`1` on Wasm OOB).

## Determinism tier

Tier 2 (pinned-FP repeatability): pure scalar IEEE-754 `f32` arithmetic agrees within `1e-5` across `x86_64`, `arm64`, and `wasm32`.
