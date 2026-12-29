# yuv444_to_rgb8@0.0.0

Convert `npixels` (`0..1024`) packed 24-bit studio-range YUV 4:4:4 pixels from `src[0..3*npixels)` to packed RGB8 at `dst[0..3*npixels)` using exact Q14 integer arithmetic and `[0, 255]` clamping. Parameter `std` selects the ITU-R matrix: `0` = BT.601, `1` = BT.709, `2` = BT.2020 (returns `-1` if `std > 2`). Uses `Y' = Y - 16`, `U' = U - 128`, `V' = V - 128`, `C = 19077 * Y'`, and standard Q14 chroma weights `(rv, gu, gv, bu)`: BT.601 `(26149, -6418, -13320, 33050)`, BT.709 `(29372, -3494, -8735, 34636)`, BT.2020 `(27499, -3069, -10665, 35116)`. Returns `0` on success.
