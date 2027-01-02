# audio/rfft_f32@0.0.0

Real-valued radix-2 FFT (`inverse = 0`) and inverse real FFT (`inverse = 1`) on IEEE-754 `f32` buffers using a half-size complex radix-2 Cooley-Tukey FFT (`M = n/2`) with Hermitian symmetry unpack/pack and 6-term `f64` Taylor twiddles.

## Signature
`(src: ptr<u8>, src_bytes: u64, dst: ptr<u8>, dst_bytes: u64, n: u64, inverse: u64) -> i64`
- `n`: even power-of-2 real sample count (`4 <= n <= 16384`).
- `inverse == 0` (forward RFFT): reads `n` real `f32` samples from `src` (`src_bytes >= 4*n`, max `65544`), writes `n/2 + 1` interleaved complex `(re, im)` `f32` bins (`(n + 2) * 4` bytes) to `dst` (`dst_bytes >= 4*(n + 2)`, max `65544`).
- `inverse == 1` (inverse IRFFT): reads `n/2 + 1` interleaved complex `(re, im)` `f32` bins (`(n + 2) * 4` bytes) from `src` (`src_bytes >= 4*(n + 2)`, max `65544`), writes `n` real `f32` samples (`4*n` bytes) to `dst` (`dst_bytes >= 4*n`, max `65544`), scaled by `1/n`.
- `src` and `dst` are disjoint buffers.
- Returns `0` on success, `-1` on invalid arguments.
