# color/waveform_luma_rgb8

Accumulate a 64×64 saturating-`u8` broadcast BT.709 luminance waveform scope (`4096` bytes, row 0 = peak white, row 63 = black) from `npixels` (`0..1024`) packed RGB8 pixels using `params = [width, col_scale_q16]`.
