# geom/qem_quadric_accum

Accumulates Garland-Heckbert plane error quadrics `Q += p * p^T` (stored as 10 symmetric `f32` coefficients `[q00, q01, q02, q03, q11, q12, q13, q22, q23, q33]`) from a batch of `n_tris` triangles into `q_out`.

## Behavior

- `tris_in` (`n_tris * 36` bytes): `n_tris` triangles `[p0(3), p1(3), p2(3)]` (`f32`).
- `q_out` (40 bytes, `readwrite`): 10 symmetric quadric coefficients accumulated in place (`q00..q33`).
- `n_tris` (`u32`, `0..64`).
- For each triangle, computes `n = (p1 - p0) × (p2 - p0)`; if `|n|^2 > 0`, normalizes `n`, computes `d = -dot(n, p0)`, and adds `p * p^T` where `p = [nx, ny, nz, d]` to `q_out`. Degenerate zero-area triangles are skipped.
- Returns `0` on success, `1` if `n_tris > 64` or Wasm OOB.

## Determinism tier

Tier 2 (pinned-FP repeatability): pure scalar IEEE-754 `f32` arithmetic agrees within `1e-5` across `x86_64`, `arm64`, and `wasm32`.
