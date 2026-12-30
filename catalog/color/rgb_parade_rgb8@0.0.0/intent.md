# color/rgb_parade_rgb8

Accumulate a 3-panel 64×64 saturating-`u8` broadcast RGB parade scope (`3 × 4096 = 12288` bytes: `[R | G | B]`, row 0 = 255, row 63 = 0) from `npixels` (`0..1024`) packed RGB8 pixels using `params = [width, col_scale_q16]`.
