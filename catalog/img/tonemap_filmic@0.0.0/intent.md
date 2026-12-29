# img/tonemap_filmic@0.0.0

Applies the Uncharted 2 / Hable filmic HDR tonemap curve `H(x) = ((x*(A*x + C*B) + D*E) / (x*(A*x + B) + D*F)) - E/F` (`A=0.15, B=0.50, C=0.10, D=0.20, E=0.02, F=0.30`), multiplied by `white_scale` and clamped to `[0, 1]`, across `npixels` RGBA `float32` pixels (preserving alpha), with 0-ULP pinned IEEE-754 f32 agreement across x86-64, arm64, and wasm32.
