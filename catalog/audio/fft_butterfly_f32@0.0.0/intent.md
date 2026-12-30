# audio/fft_butterfly_f32@0.0.0

In-place radix-2 decimation-in-time complex `f32` FFT butterfly pass over `pairs` interleaved `(re, im)` pairs: for each `i in 0..pairs-1`, computes `t = tw[i] * b[i]`, writes `a[i] = a[i] + t` and `b[i] = a[i] - t`, and returns `a`.

## wasm32

In-place radix-2 DIT complex float32 FFT butterfly pass over `pairs` (`<= 512`) interleaved `(re, im)` pairs, returning `a`.

- ABI: `(a, b, tw, pairs: i32) -> a_out: i32`.
