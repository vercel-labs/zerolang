# chroma_upsample_422_h@0.0.0

Horizontally upsample `n_in` (`0..1024`) 4:2:2 chroma samples from `src[0..n_in)` to `2*n_in` 4:4:4 samples at `dst[0..2*n_in)` using cosited linear interpolation: `dst[2*i] = src[i]` and `dst[2*i+1] = (src[i] + src[min(i+1, n_in-1)] + 1) >> 1`. Disjoint buffers. Returns `0`.
