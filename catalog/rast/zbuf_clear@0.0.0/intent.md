# rast/zbuf_clear@0.0.0

Fills a 16-byte-aligned `f32` depth buffer of `count_pixels` elements with `clear_depth`, writing four floats per iteration with `movaps` and handling any 1..3 pixel remainder with `movss`.
