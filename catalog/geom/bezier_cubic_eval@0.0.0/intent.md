# geom/bezier_cubic_eval

Evaluates a 3D cubic Bezier curve position `B(t)` and first derivative `B'(t)` using de Casteljau's algorithm.

## Behavior

Reads 13 packed `f32` values `[p0(3), p1(3), p2(3), p3(3), t]` (52 bytes) from `params_in`, writes 6 `f32` `[pos(3), deriv(3)]` (24 bytes) to `out`, and returns `0` (`1` on Wasm OOB):
- `u = 1.0 - t`
- `q0 = u*p0 + t*p1`, `q1 = u*p1 + t*p2`, `q2 = u*p2 + t*p3`
- `r0 = u*q0 + t*q1`, `r1 = u*q1 + t*q2`
- `pos = u*r0 + t*r1`, `deriv = 3.0 * (r1 - r0)`.

## Determinism tier

Tier 2 (pinned-FP repeatability): pure scalar IEEE-754 `f32` arithmetic agrees within `1e-6` across `x86_64`, `arm64`, and `wasm32`.
