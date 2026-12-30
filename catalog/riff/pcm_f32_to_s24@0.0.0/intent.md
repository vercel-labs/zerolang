# riff/pcm_f32_to_s24@0.0.0

Encode `frames` (`<= 1024`) IEEE-754 `f32` audio samples from `src[0..4*frames)` into packed 24-bit signed little-endian PCM in `dst[0..3*frames)`.

- Sanitizes NaN inputs (`(bits & 0x7fffffff) > 0x7f800000`) to `0.0` so all architectures produce `00 00 00` without trapping, clamps each sample to `[-1.0, 1.0]`, scales by `8388608.0` (`2^23`), truncates toward zero, and saturates the integer result to `[-8388608, 8388607]`.
- Returns `frames` on success, `-1` if `frames > 1024` (failing closed without touching `dst`).
