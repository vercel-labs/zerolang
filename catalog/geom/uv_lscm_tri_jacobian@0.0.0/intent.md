# geom/uv_lscm_tri_jacobian

Computes the exact Lévy et al. (2002) Least-Squares Conformal Maps (LSCM) local 2D orthonormal frame and conformal matrix row coefficients for a 3D triangle.

## Behavior

- `tri_in` (36 bytes): `[p0(3), p1(3), p2(3)]` (`f32`).
- `out` (28 bytes): `[w0_re, w0_im, w1_re, w1_im, w2_re, w2_im, area]` (`f32`), where in local orthonormal triangle coordinates `(0, 0), (x1, 0), (x2, y2)` with `s = 1 / sqrt(x1 * y2)`:
  - `w0 = ((x1 - x2) * s, -y2 * s)`
  - `w1 = (x2 * s, y2 * s)`
  - `w2 = (-x1 * s, 0.0)`
  - `area = 0.5 * x1 * y2`.
- Satisfies `sum_j W_j * (u_j + i v_j) = 0` identically for every 2D similarity mapping `(u_j, v_j)`.
- Returns `0` on success, `1` if the triangle is degenerate (`|p1 - p0| == 0` or altitude `y2 == 0`) or Wasm OOB.

## Determinism tier

Tier 2 (pinned-FP repeatability): pure scalar IEEE-754 `f32` arithmetic agrees within `1e-5` across `x86_64`, `arm64`, and `wasm32`.
