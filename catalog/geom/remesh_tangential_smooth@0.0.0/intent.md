# geom/remesh_tangential_smooth

Botsch-Kobbelt tangential Laplacian vertex smoothing step: computes the uniform umbrella centroid `c` of `k` 1-ring neighbors (`1 <= k <= 64`), projects `d = c - v` onto the vertex tangent plane orthogonal to unit normal `n`, and outputs `v + lambda * (d - dot(d, n) * n)`.

## Behavior

- `v_norm_in` (28 bytes): `[vx, vy, vz, nx, ny, nz, lambda]` (`f32`).
- `nbrs_in` (`k * 12` bytes): `k` neighbor positions (`f32[3]`).
- `out` (12 bytes): smoothed 3D position (`f32[3]`).
- `k` (`u32`, `1..64`).
- Returns `0` on success, `1` if `k == 0`, `k > 64`, or Wasm OOB.

## Determinism tier

Tier 2 (pinned-FP repeatability): pure scalar IEEE-754 `f32` arithmetic agrees within `1e-5` across `x86_64`, `arm64`, and `wasm32`.
