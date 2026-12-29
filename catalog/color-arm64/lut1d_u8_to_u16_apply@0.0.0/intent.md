# lut1d_u8_to_u16_apply@0.0.0

Apply a caller-owned 512-byte 8-to-16-bit 1D transfer lookup table `lut[0..512)` (`256 × u16`, `align: 2`, e.g., IEC sRGB/PQ/HLG EOTF) to `n` (`0..2048`) 8-bit samples `src[0..n)` into `dst[0..2*n)` (`align: 2`). Disjoint buffers. Returns `0`.
