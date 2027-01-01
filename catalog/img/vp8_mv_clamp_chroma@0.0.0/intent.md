# img/vp8_mv_clamp_chroma@0.0.0

Exact RFC 6386 / `libvpx` VP8 inter-frame motion vector clamping (`vp8_clamp_mv` / `vp8_clamp_mv2`) and RFC 6386 §18.1 chroma motion vector derivation (`vp8_build_uvmvs`, including VP8 version-3 `full_pixel` truncation) across `x86_64`, `arm64`, and `wasm32`.

- Signature: `(in_buf[16], out_mv[4], mode) -> 0 | -1`
- `mode = 0` (MV clamp): `in_buf` holds `6 × i16` LE `[mv_row, mv_col, min_row, max_row, min_col, max_col]` (1/8-pel units). Fails closed (`-1`, `out_mv` unchanged) if `min_row > max_row` or `min_col > max_col`. Writes clamped `[row (i16), col (i16)]` to `out_mv[0..3]`.
- `mode = 1` (chroma MV, sub-pixel): `in_buf` holds `8 × i16` LE `[r0, c0, r1, c1, r2, c2, r3, c3]` (4 luma 1/8-pel sub-block MVs; repeat `(r, c)` four times for non-SPLITMV). Computes `s = sum(4)`, `out = (s < 0) ? -((-s + 4) >> 3) : ((s + 4) >> 3)` (exact C truncation `(s + (s < 0 ? -4 : 4)) / 8`).
- `mode = 2` (chroma MV, version-3 `full_pixel`): same as `mode = 1`, followed by bitwise `& ~7` (`0xfffffff8`) on both row and col components.
- Fails closed (`-1`) on `mode > 2`.
