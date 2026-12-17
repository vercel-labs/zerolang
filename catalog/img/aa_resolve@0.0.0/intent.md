# img/aa_resolve@0.0.0

Downsamples a supersampled linear RGBA32F framebuffer of size `(w * scale, h * scale)` to `(w, h)` by averaging each `scale x scale` pixel block for `1 <= w <= 4096`, `1 <= h <= 4096`, and `1 <= scale <= 8`. Returns `dst_lo` untouched when `w`, `h`, or `scale` is zero or above those bounds.
