# yuv422_to_rgb8@0.0.0

Convert `npairs` (`0..512`, i.e., `2*npairs` pixels) packed YUYV 4:2:2 pixel pairs (`Y0, U, Y1, V`, 4 bytes/pair) from `src[0..4*npairs)` to packed RGB8 (`6*npairs` bytes) at `dst[0..6*npairs)` using studio-range Q14 integer math with `[0, 255]` clamping. Parameter `std` selects the ITU-R matrix: `0` = BT.601, `1` = BT.709, `2` = BT.2020 (returns `-1` if `std > 2`). Disjoint buffers. Returns `0` on success.
