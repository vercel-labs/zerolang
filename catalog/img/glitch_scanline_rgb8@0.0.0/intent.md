# img/glitch_scanline_rgb8

Apply a deterministic PRNG scanline glitch (horizontal slice shift + R/B channel separation) to one packed RGB8 row of `width` (`0..1024`) pixels using `params = [seed, row, max_shift, rgb_split]`.
