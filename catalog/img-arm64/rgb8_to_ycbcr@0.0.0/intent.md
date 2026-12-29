# rgb8_to_ycbcr@0.0.0

Convert `npixels` (`0..1024`) packed 24-bit RGB8 pixels from `src[0..3*npixels)` into ITU-R BT.601 full-range JPEG YCbCr at `dst[0..3*npixels)` using exact Q14 integer arithmetic with clamping to `[0, 255]`: `Y = clamp8((4899*R + 9617*G + 1868*B + 8192) >> 14)`, `Cb = clamp8(128 + ((-2764*R - 5428*G + 8192*B + 8192) >> 14))`, `Cr = clamp8(128 + ((8192*R - 6860*G - 1332*B + 8192) >> 14))`. Preserves exact neutral gray `(v,v,v) -> (v,128,128)`. Disjoint buffers. Returns `0`.
