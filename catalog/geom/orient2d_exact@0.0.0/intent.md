# geom/orient2d_exact

Robust 2D orientation predicate for three `f32` points `a, b, c`, evaluated in promoted IEEE-754 `f64` precision.

## Behavior

Reads 6 `f32` values `[ax, ay, bx, by, cx, cy]` (24 bytes, 4-byte aligned) from `pts_in` and returns `sign`:
- `0`: collinear (`det == 0.0`)
- `1`: counter-clockwise / positive (`det > 0.0`)
- `2`: clockwise / negative (`det < 0.0`)
- `3`: out-of-bounds pointer (Wasm32)

where `det = (f64(ax) - f64(cx)) * (f64(by) - f64(cy)) - (f64(ay) - f64(cy)) * (f64(bx) - f64(cx))`.

## Determinism tier

Tier 1 (cross-ISA bit-exact): promoted IEEE-754 `f64` subtraction and multiplication without FMA yields bit-identical orientation signs across `x86_64`, `arm64`, and `wasm32`.
