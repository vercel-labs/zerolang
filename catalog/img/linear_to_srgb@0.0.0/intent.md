# img/linear_to_srgb@0.0.0

Converts an array of `n_pixels` linear RGBA32F pixels to packed 24-bit RGB8 using the exact IEC 61966-2-1 sRGB transfer function (`12.92 * c` for `c <= 0.0031308`, `1.055 * c^(1/2.4) - 0.055` otherwise).
