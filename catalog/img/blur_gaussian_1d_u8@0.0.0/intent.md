# img/blur_gaussian_1d_u8

Apply one 1D 5-tap symmetric separable Gaussian blur pass to `n` (`0..4096`) unsigned 8-bit samples with clamp-to-edge boundaries and caller-supplied Q14 weights `[w0, w1, w2]` (`[w2, w1, w0, w1, w2]`). Call horizontally then vertically for 2D separable Gaussian blur.
