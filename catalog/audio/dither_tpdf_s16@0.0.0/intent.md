# audio/dither_tpdf_s16@0.0.0

Quantize `count` (`<= 2048`) `f32` audio samples in `src` to signed 16-bit LE PCM in `dst` using deterministic Triangular PDF (TPDF) dithering driven by the 32-bit LCG state in `rng_state[0]`.

- Advances `s = s * 1664525 + 1013904223` twice per sample, forms `d = ((i32)((s1 >> 16) & 0xffff) - (i32)((s2 >> 16) & 0xffff)) * 2^-16`, computes `x = src[i] * 32767.0f + d`, clamps `x` (and NaN) to `[-32768.0f, 32767.0f]`, truncates to `i16`, and writes back `rng_state[0]`.
- Fails closed (`-1`) if `count > 2048`; otherwise returns `count`.
