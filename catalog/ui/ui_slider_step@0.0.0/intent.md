# ui/ui_slider_step@0.0.0

Branchlessly computes `clamp(val + delta, lo, hi)` for signed 32-bit slider ranges.

## wasm32

Compute signed 64-bit `clamp(val + delta, lo, hi)`.

- ABI: `(val, delta, lo, hi: i64) -> clamped: i64`.
