# depth_composite_rgba8@0.0.0

Z-buffer depth composite `npixels` (`0..1024`) pixels from `src[0..8*npixels)` into `dst[0..8*npixels)` in place, where each 8-byte pixel holds `(R, G, B, A, Z_u32_le)` (smaller `Z` is closer). For each pixel with `src_a > 0` and `src_z <= dst_z`: if `src_a == 255`, overwrites all 8 bytes (color and depth); if `1 <= src_a <= 254`, alpha-blends RGB over `dst` using exact integer `/255` (`out_c = ((x+128)+((x+128)>>8))>>8`), sets `out_a = src_a + round(dst_a*(255-src_a)/255)`, and updates `dst_z = src_z`. Disjoint buffers. Returns `0`.
