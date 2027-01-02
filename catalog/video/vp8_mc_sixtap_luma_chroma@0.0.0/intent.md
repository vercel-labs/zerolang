# video/vp8_mc_sixtap_luma_chroma@0.0.0

Performs exact RFC 6386 §18.3 separable two-pass VP8 motion compensation (6-tap bicubic `mode=0` or bilinear `mode=1`, 1/8-pel subpixel `(mx, my) ∈ [0..7]²`, explicit border clamping, intermediate `[0..255]` clamp between horizontal and vertical passes, exact `(sum + 64) >> 7` rounding) for any VP8 block size `blk_w, blk_h ∈ {4, 8, 16}`.

## Signature
`(ref: ptr<u8>, ref_bytes: u64, params: ptr<u8>, work: ptr<u8>, out: ptr<u8>) -> i64`
- `ref` (`read`, `align: 1`, `ref_bytes` in `[16, 65536]`): strided reference plane (`ref_stride * ref_h <= ref_bytes`).
- `params` (`read`, `align: 4`, `40` bytes): `{ ref_w, ref_h, ref_stride, rx (i32), ry (i32), mx (0..7), my (0..7), blk_w (4|8|16), blk_h (4|8|16), mode (0|1) }`.
- `work` (`readwrite`, `align: 4`, `512` bytes): scratch for 6-tap filter tables and `21×16` horizontal-pass buffer.
- `out` (`write`, `align: 1`, `256` bytes): receives `blk_w * blk_h` predicted bytes tightly packed row-by-row.
- Returns `blk_w * blk_h` on success, or `-1` on invalid parameters.
