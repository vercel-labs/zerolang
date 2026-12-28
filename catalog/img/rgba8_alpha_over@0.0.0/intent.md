# rgba8_alpha_over@0.0.0

Composite `npixels` (`0..1024`) packed RGBA8 pixels from `src[0..4*npixels)` over `dst[0..4*npixels)` in place using exact integer straight-alpha Porter-Duff Source-Over (`(src*sa + dst*(255-sa) + 127)/255`). Returns `0`.
