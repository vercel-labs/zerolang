# ycbcr_to_rgb8@0.0.0

Convert `npixels` (`0..1024`) packed 24-bit ITU-R BT.601 full-range JPEG YCbCr pixels from `src[0..3*npixels)` into RGB8 at `dst[0..3*npixels)` using exact Q14 integer arithmetic with clamping to `[0, 255]`: `R = clamp8(Y + ((22970*cr + 8192) >> 14))`, `G = clamp8(Y + ((-5638*cb - 11700*cr + 8192) >> 14))`, `B = clamp8(Y + ((29032*cb + 8192) >> 14))` where `cb = Cb - 128`, `cr = Cr - 128`. Disjoint buffers. Returns `0`.
