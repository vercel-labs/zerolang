# geom/sdf_smooth_ops

Polynomial smooth CSG SDF operations: smooth union (`op=0`), smooth intersection (`op=1`), and smooth subtraction (`op=2`, subtracting `b` from `a`).

## Behavior

Reads `[a, b, k]` (3 `f32`, 12 bytes) from `params_in` and `op` (`0..2`). Writes `[dist, blend_h]` (2 `f32`, 8 bytes) to `out` and returns `0` (`1` if `op > 2` or Wasm OOB).
- For `op == 2`, `b` is negated and combined as smooth max (`smax(a, -b, k)`).
- If `k <= 0.0`, falls back to exact hard `min`/`max` with `blend_h` in `{0.0, 1.0}`.
- If `k > 0.0`: `h = clamp(0.5 + 0.5 * ((op==0 ? b-a : a-b) / k), 0.0, 1.0)`, `dist = mix(b, a, h) + (op==0 ? -1 : +1) * k * h * (1 - h)`.

## Determinism tier

Tier 2 (pinned-FP repeatability): pure scalar IEEE-754 `f32` arithmetic agrees within `1e-6` across `x86_64`, `arm64`, and `wasm32`.
