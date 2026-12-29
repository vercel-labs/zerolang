# rgb8_to_yuv444@0.0.0

Convert `npixels` (`0..1024`) packed 24-bit RGB8 pixels from `src[0..3*npixels)` to studio-range YUV 4:4:4 at `dst[0..3*npixels)` (`Y` in `[16, 235]`, `U`/`V` in `[16, 240]`) using exact Q14 integer arithmetic. Parameter `std` selects the ITU-R matrix: `0` = BT.601, `1` = BT.709, `2` = BT.2020 (returns `-1` if `std > 2`). Maps `(0,0,0) -> (16,128,128)`, `(255,255,255) -> (235,128,128)`, and every neutral gray `(v,v,v) -> (Y,128,128)`. Disjoint buffers. Returns `0` on success.
