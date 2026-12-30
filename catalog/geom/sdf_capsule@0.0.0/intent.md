# geom/sdf_capsule

Signed distance from a 3D point `p` to a capsule defined by segment endpoints `a`, `b` and radius `r`.

## Behavior

Reads 10 packed IEEE-754 `f32` values `[px, py, pz, ax, ay, az, bx, by, bz, r]` (40 bytes, 4-byte aligned) from `params_in`, writes 1 `f32` (`signed_dist`, 4 bytes) to `out`, and returns `status = 0` on success (or `1` on out-of-bounds memory pointer on Wasm32):
- `pa = p - a`, `ba = b - a`, `denom = dot(ba, ba)`
- If `denom > 0`, `h = clamp(dot(pa, ba) / denom, 0.0, 1.0)`; else `h = 0.0` (degenerate segment falls back to sphere at `a`).
- `signed_dist = sqrt(dot(pa - ba * h, pa - ba * h)) - r`.

## Determinism tier

Tier 2 (pinned-FP repeatability): pure scalar IEEE-754 single-precision arithmetic (`+`, `-`, `*`, `/`, `sqrt`, `min`, `max`, no FMA) agrees within `1e-6` across `x86_64`, `arm64`, and `wasm32` on all finite inputs.
