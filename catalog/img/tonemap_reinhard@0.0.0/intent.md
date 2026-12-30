# img/tonemap_reinhard@0.0.0

Applies the extended Reinhard HDR tonemap operator `out = (x * (1 + x * inv_white_sq)) / (1 + x)` where `x = max(src * exposure, 0)` across `npixels` RGBA `float32` pixels (preserving alpha), given `cfg = [exposure, inv_white_sq, 0, 0]` (16 bytes), with pinned 0-ULP IEEE-754 f32 agreement across x86-64, arm64, and wasm32.
