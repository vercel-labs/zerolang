# wasm/im2col_tile_f32@0.0.0

## Purpose

Extract a bounded output-row tile `[out_y0, out_y0 + out_h)` of a `3×3` `im2col` column matrix
from an `H × W` `f32` feature plane (`stride ∈ {1, 2}`, `pad ∈ {0, 1}`) with exact zero-padding,
avoiding full-frame `im2col` allocation during `Conv2D` image inference.

## Behavior

On each call `im2col_3x3_f32(src, dst, h, w, out_y0, out_h, stride, pad)`:

1. Validates `1 <= h, w <= 128`, `stride ∈ {1, 2}`, `pad ∈ {0, 1}`, `h + 2*pad >= 3`,
   `w + 2*pad >= 3`, `out_y0 + out_h <= out_h_total`, `out_h * out_w * 9 <= 16384`, full 64 KiB
   byte spans, and non-overlap between `dst` and `src`; returns `1` before any write on violation.
2. If `out_h == 0`, returns `0` without writing memory.
3. For each tiled output `(out_y0 + ty, ox)` and `3×3` kernel tap `(ky, kx)`, writes
   `src[iy * w + ix]` when `0 <= iy < h && 0 <= ix < w`, otherwise `0.0f`.
4. Returns `0`.
