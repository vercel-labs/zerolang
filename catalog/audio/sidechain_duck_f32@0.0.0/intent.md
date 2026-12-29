# audio/sidechain_duck_f32@0.0.0

External sidechain compressor/ducker: tracks peak envelope of `key[i]` with attack/release coefficients and attenuates `dst[i]` in place when the sidechain envelope exceeds `thresh` (clamped at `min_gain`), returning `count`.
