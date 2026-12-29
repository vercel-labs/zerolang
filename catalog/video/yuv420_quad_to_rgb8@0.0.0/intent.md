# yuv420_quad_to_rgb8@0.0.0

Convert `nquads` (`0..256`) packed 2x2 studio-range YUV 4:2:0 quads (`Y00, Y01, Y10, Y11, U, V`, 6 bytes/quad) from `src[0..6*nquads)` to 4 packed RGB8 pixels per quad (`12*nquads` bytes) at `dst[0..12*nquads)` using exact Q14 integer arithmetic and `[0, 255]` clamping. Parameter `std` selects the ITU-R matrix: `0` = BT.601, `1` = BT.709, `2` = BT.2020 (returns `-1` if `std > 2`). Disjoint buffers. Returns `0` on success.
