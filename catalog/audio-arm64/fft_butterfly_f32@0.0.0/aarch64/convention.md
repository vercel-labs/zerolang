# audio-arm64/fft_butterfly_f32@0.0.0 calling convention (aarch64)

- `x0`: `a` (`readwrite` pointer to `pairs * 8` bytes of interleaved `(re, im)` `f32` pairs, 4-byte aligned)
- `x1`: `b` (`readwrite` pointer to `pairs * 8` bytes, disjoint from `a` and `tw`, 4-byte aligned)
- `x2`: `tw` (`read` pointer to `pairs * 8` bytes of `(wr, wi)` `f32` twiddles, 4-byte aligned)
- `x3`: `pairs` (`u64` pair count)
- Returns `x0 = a`. Clobbers `x4, x5, x6, x7, x9, v0..v7, flags`. Stack: `0` bytes.
