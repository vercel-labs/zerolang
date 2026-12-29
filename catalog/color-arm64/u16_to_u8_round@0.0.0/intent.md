# u16_to_u8_round@0.0.0

Quantize `n` (`0..2048`) unsigned 16-bit samples `src[0..2*n)` (`align: 2`) to 8-bit `dst[0..n)` using exact nearest rounding `(v * 255 + 32768) >> 16` (preserving exact endpoints `0 -> 0` and `65535 -> 255`). Disjoint buffers. Returns `0`.
