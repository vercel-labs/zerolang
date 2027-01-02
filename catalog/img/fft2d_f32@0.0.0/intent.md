# img/fft2d_f32@0.0.0

In-place separable 2D radix-2 Cooley-Tukey complex FFT (`inverse = 0`) and IFFT (`inverse = 1`) on row-major interleaved IEEE-754 `f32` `(re, im)` grids (`width × height`) using 6-term `f64` Taylor twiddles.

## Signature
`(data: ptr<u8>, data_bytes: u64, width: u64, height: u64, inverse: u64) -> i64`
- `width`, `height`: power-of-2 integers in `[2, 512]` with `width * height <= 65536`.
- `data`: `readwrite`, `align: 4`, `data_bytes >= width * height * 8` (max `524288` bytes).
- `inverse`: `0` (forward 2D DFT) or `1` (inverse 2D DFT scaled by `1 / (width * height)`).
- Returns `0` on success, `-1` on invalid arguments.
