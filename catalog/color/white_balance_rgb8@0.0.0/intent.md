# color/white_balance_rgb8

Apply temperature and tint white balance (`params = [temp_q12, tint_q12]`) to `npixels` (`0..1024`) packed RGB8 pixels: derives Q12 channel gains `(4096 + temp + tint/2, 4096 - tint, 4096 - temp + tint/2)` clamped `>= 0` and scales RGB into `[0, 255]`.
