# audio/fft_radix2_inplace_f32@0.0.0

In-place iterative radix-2 Cooley-Tukey complex FFT / IFFT on interleaved IEEE-754 `f32` `[re, im]` pairs (`N = 2..16384`, power of 2).

## ABI
`(data: ptr<u8>, data_bytes: u64, n: u64, inverse: u64) -> i64`
- `data`: interleaved `[re_0, im_0, ..., re_{n-1}, im_{n-1}]` (`n * 8` bytes, 4-byte aligned).
- `data_bytes`: byte capacity of `data` (`<= 131072`, must satisfy `n * 8 <= data_bytes`).
- `n`: FFT length (`2 <= n <= 16384`, power of 2).
- `inverse`: `0` for forward DFT ($X[k] = \sum x[n] e^{-i 2\pi k n / N}$), `1` for inverse DFT ($x[n] = \frac{1}{N} \sum X[k] e^{+i 2\pi k n / N}$).
- Returns `0` on success, `-1` on invalid arguments.

## Numerical Accuracy
- Stage twiddle angles $\theta = \pm 2\pi / m$ ($m \ge 8$) are evaluated via 6-term `f64` Taylor polynomials (`< 4e-14` error on $[0, \pi/4]$) and stepped in `f64` (`< 1.5e-7` normalized L2 error vs independent `f64` DFT across $N \in \{64, 256, 1024, 4096, 16384\}$).
