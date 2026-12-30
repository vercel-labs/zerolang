# audio/mix_add_gain_f32@0.0.0

## x86_64

Accumulates `dst[i] += src[i] * gain` across `count` float32 samples, returning `dst`.

## arm64

Accumulates `dst[i] += src[i] * gain` across `count` float32 samples (IEEE-754 float32 bits in `w3`), returning `dst`.

## wasm32

Accumulates `dst[i] += src[i] * gain` across `count` (`<= 1024`) float32 samples (`gain` as IEEE-754 bits in `gain_bits`), returning `dst`.

- ABI: `(dst, src, count, gain_bits: i32) -> dst_out: i32`.
