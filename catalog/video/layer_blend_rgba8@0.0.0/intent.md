# layer_blend_rgba8@0.0.0

Blend `npixels` (`0..1024`) RGBA8 pixels from `src[0..4*npixels)` over `dst[0..4*npixels)` in place using selectable blend mode `mode`: `0`=Multiply, `1`=Screen, `2`=Overlay, `3`=Darken, `4`=Lighten, `5`=Add (Linear Dodge), `6`=Difference (returns `-1` if `mode > 6`). For each RGB channel computes blended value `b`, then mixes by source alpha `dst_c = round((b * sa + dst_c * (255 - sa)) / 255)` and updates `dst_a = sa + round(dst_a * (255 - sa) / 255)` using exact integer `/255`. Disjoint buffers. Returns `0` on success.
