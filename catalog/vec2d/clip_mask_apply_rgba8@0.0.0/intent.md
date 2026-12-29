# clip_mask_apply_rgba8@0.0.0

Composite `n` (`0..1024`) premultiplied RGBA8 pixels `src[0..4*n)` over disjoint premultiplied RGBA8 `dst[0..4*n)` in place, modulated by an 8-bit anti-aliased clipping/coverage mask `mask[0..n)`. For each pixel: `ms_c = (src_c * m + 127) / 255` (`c = R,G,B,A`), `dst_c = min(255, ms_c + (dst_c * (255 - ms_a) + 127) / 255)`. Returns `0`.
