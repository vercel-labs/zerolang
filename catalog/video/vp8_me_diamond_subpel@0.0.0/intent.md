# video/vp8_me_diamond_subpel@0.0.0

Performs bounded diamond integer-pel motion estimation followed by optional 1/2-pel bilinear subpixel refinement for a `16×16` macroblock over a strided reference plane (`ref_w, ref_h ∈ [16, 512]`, `ref_stride * ref_h <= ref_bytes <= 65536`), outputting the best 1/8-pel motion vector `(mv_x_q8, mv_y_q8)` and final SAD.

## Signature
`(src_blk: ptr<u8>, ref_plane: ptr<u8>, ref_bytes: u64, params: ptr<u8>, out_mv: ptr<u8>) -> i64`
- `src_blk` (`read`, `align: 1`, `256` bytes): tightly packed `16×16` source macroblock.
- `ref_plane` (`read`, `align: 1`, `ref_bytes` in `[256, 65536]`): strided reference luma plane.
- `params` (`read`, `align: 4`, `32` bytes = `8 × i32`): `{ ref_w, ref_h, ref_stride, start_x, start_y, max_steps (1..16), mv_penalty (0..64), subpel_enable (0|1) }`.
- `out_mv` (`write`, `align: 4`, `16` bytes = `4 × i32`): `{ best_mv_x_q8, best_mv_y_q8, best_sad, steps_used }`.
- Returns `best_sad` (`0..65280`) on success, or `-1` on invalid parameters.
