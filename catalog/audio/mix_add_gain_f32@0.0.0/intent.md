# audio/mix_add_gain_f32@0.0.0

## x86_64

Accumulates `dst[i] += src[i] * gain` across `count` float32 samples, returning `dst`.

## arm64

Accumulates `dst[i] += src[i] * gain` across `count` float32 samples (IEEE-754 float32 bits in `w3`), returning `dst`.
