# img/halation_rgb8

Apply photographic film halation over `npixels` (`0..1024`) packed RGB8 pixels: extracts red-channel highlight excess `max(0, blur_r - threshold)`, scales by warm RGB gains `[r_gain_q8, g_gain_q8, b_gain_q8]`, and screen-blends onto `src` into `dst`.
