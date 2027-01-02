# gfx2d-wasm/fb_blend_u32@0.0.0

Alpha-blends two 32-bit BGRX8888 colors (`dst` and `src`) with `alpha` (`0` returns `dst`, `>=255` unsigned returns `src`, `1..254` computes `(dst*(256-a) + src*a) >> 8` per RGB channel with top byte cleared).
