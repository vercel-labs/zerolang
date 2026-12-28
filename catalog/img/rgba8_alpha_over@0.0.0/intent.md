# rgba8_alpha_over@0.0.0

Blend `npixels` (`0..1024`) packed RGBA8 pixels from `src[0..4*npixels)` over `dst[0..4*npixels)` in place using exact integer arithmetic: `dst_rgb = (src_rgb * sa + dst_rgb * (255 - sa) + 127) / 255` and `dst_a = sa + (dst_a * (255 - sa) + 127) / 255`. Matches exact straight-alpha Porter-Duff Source-Over for opaque destinations (`dst_a == 255`); for translucent destinations (`dst_a < 255`), RGB channels are linearly blended by `src_a / 255` without dividing by output alpha. Returns `0`.
