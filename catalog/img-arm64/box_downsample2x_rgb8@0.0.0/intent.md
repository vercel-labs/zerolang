# box_downsample2x_rgb8@0.0.0

Downsample a pair of packed 24-bit RGB8 scanlines `row0` and `row1` (`6 * out_pixels` bytes each) by 2x2 box averaging with half-up rounding `((a+b+c+d+2)>>2)` into `dst` (`3 * out_pixels` bytes), for `0 <= out_pixels <= 682`. Returns `0`, or `-1` if `out_pixels > 682`.
