# video/vp8_mb_mode_mv_decode@0.0.0

Decodes an RFC 6386 §16–§17 VP8 inter macroblock's prediction mode (`INTRA`, `ZEROMV`, `NEARESTMV`, `NEARMV`, `NEWMV`), reference frame (`LAST=1`, `GOLDEN=2`, `ALTREF=3`), and 1/8-pel motion vector `(mv_y, mv_x)` from the VP8 boolean entropy stream, performing weighted neighbor candidate selection (`above`, `left`, `above_left` with `sign_bias` flipping) and frame-boundary MV clamping.

## Signature
`(part: ptr<u8>, part_len: u64, state_in: ptr<u8>, out_mb: ptr<u8>) -> i64`
- `part` (`read`, `align: 1`, `part_len` in `[2, 65536]`): VP8 partition 0 boolean byte stream.
- `state_in` (`read`, `align: 4`, `80` bytes = `20 × i32`): boolean decoder state (`pos, range, value, bit_count`), 3 neighbor `(ref, mv_y, mv_x)` triples, `sign_bias`, MV clamp box `(min_y, max_y, min_x, max_x)`, and 8 packed probabilities `(p_intra, p_last, p_golden, p_mv_zero, p_mv_nearest, p_mv_near, p_mv_short, p_mv_sign)`.
- `out_mb` (`write`, `align: 4`, `48` bytes = `12 × i32`): `{ is_inter, ref_frame, mode, mv_y, mv_x, best_y, best_x, near_y, near_x, new_pos, new_range, new_value | (new_bit_count << 16) }`.
- Returns `new_pos` on success, or `-1` on invalid state or truncated partition.
