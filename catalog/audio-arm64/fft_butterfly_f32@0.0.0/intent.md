# audio-arm64/fft_butterfly_f32@0.0.0

In-place radix-2 decimation-in-time complex `f32` FFT butterfly pass over `pairs` interleaved `(re, im)` pairs: for each `i in 0..pairs-1`, computes `t = tw[i] * b[i]`, writes `a[i] = a[i] + t` and `b[i] = a[i] - t`, and returns `a`.
