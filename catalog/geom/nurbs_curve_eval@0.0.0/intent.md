# geom/nurbs_curve_eval

Evaluates a 3D cubic rational B-spline (NURBS) curve point `C(u)` using Cox-de Boor recursion over 4 weighted control points and 6 local knots.

## Behavior

- `ctrl_in` (64 bytes): 4 homogeneous control points `[x0,y0,z0,w0, ..., x3,y3,z3,w3]`.
- `knots_in` (28 bytes): 6 local knots plus parameter `[k0, k1, k2, k3, k4, k5, u]` around span `[k2, k3]`.
- `out` (12 bytes): evaluated 3D point `[x, y, z]`.
- Returns `0` on success, or `1` if any Cox-de Boor span denominator is `<= 0.0`, if the weighted basis sum is `0.0`, or if a Wasm pointer is out of bounds.

Handles uniform cubic B-splines (`w_i = 1`, uniform knots), clamped cubic Bezier curves (`knots = [0,0,0,1,1,1]`), and general non-uniform rational curves.

## Determinism tier

Tier 2 (pinned-FP repeatability): pure scalar IEEE-754 `f32` arithmetic agrees within `1e-5` across `x86_64`, `arm64`, and `wasm32`.
