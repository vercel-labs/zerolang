# geom/nurbs_surface_eval

Evaluates a 3D bicubic rational NURBS / B-spline / Bezier tensor-product surface patch `S(u, v)` (`deps.json` -> `nurbs_curve_eval`).

## Behavior

- `ctrl_in` (256 bytes): 4x4 row-major grid of homogeneous control points `[x, y, z, w]` (16 bytes each).
- `knots_in` (56 bytes): 14 `f32` values `[ku0..ku5, u, kv0..kv5, v]` giving the 6 local knots + parameter for both `u` and `v`.
- `out` (12 bytes): evaluated 3D surface point `[x, y, z]`.
- Returns `0` on success, or `1` if any knot span denominator is `<= 0.0`, if the total rational weight is `0.0`, or if a Wasm pointer is out of bounds.

## Determinism tier

Tier 2 (pinned-FP repeatability): pure scalar IEEE-754 `f32` arithmetic agrees within `1e-5` across `x86_64`, `arm64`, and `wasm32`.
