# img/vignette_rgb8

Apply radial quadratic vignette darkening across one packed RGB8 scanline of `width` (`0..1024`) pixels at row `y` around center `(cx, cy)` with `inv_r2_q20 = round(1048576 / R^2)` and `strength_q12`.
