# rgbe_to_rgb16_exp@0.0.0

Decode `npixels` (`0..682`) Radiance `.hdr` RGBE 4-byte shared-exponent pixels from `src[0..4*npixels)` into 16-bit linear RGB at `dst[0..6*npixels)` (`align: 2`) at exposure bias `exp_bias` (`0..255`, standard `128`). For `E == 0` or `k = E - exp_bias + 8 < -7`, writes `(0, 0, 0)`; for `-7 <= k < 0`, writes `ch >> (-k)`; for `k >= 0`, writes `min(65535, ch << min(k, 16))`. Disjoint buffers. Returns `0`.
