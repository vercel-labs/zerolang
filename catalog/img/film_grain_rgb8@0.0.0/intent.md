# img/film_grain_rgb8

Add deterministic PRNG midtone-weighted triangular film grain to `npixels` (`0..1024`) packed RGB8 pixels using `params = [seed, strength_q8]`. Pure black and pure white receive zero grain; midtones receive full strength.
