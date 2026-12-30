# riff/pcm_s24_to_f32@0.0.0

Decode `frames` (`<= 1024`) packed 24-bit signed little-endian PCM samples from `src[0..3*frames)` into normalized IEEE-754 `f32` samples in `dst[0..4*frames)` by multiplying each sign-extended 24-bit integer by exact `2^-23` (`1 / 8388608`).

- Returns `frames` on success, `-1` if `frames > 1024` (failing closed without writing `dst`).
