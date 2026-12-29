# rgba8_premultiply@0.0.0

Convert `npixels` (`0..1024`) straight-alpha RGBA8 pixels from `src[0..4*npixels)` into premultiplied RGBA8 at `dst[0..4*npixels)` using exact rounded integer division `dst_rgb = (src_rgb * a + 127) / 255`, preserving `a`. Disjoint buffers. Returns `0`.
