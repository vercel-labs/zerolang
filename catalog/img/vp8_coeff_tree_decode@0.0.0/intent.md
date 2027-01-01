# img/vp8_coeff_tree_decode@0.0.0

Exact RFC 6386 §13.2–13.4 VP8 4×4 DCT/WHT coefficient token-tree decoder (shared 1:1 between Lossy WebP VP8 keyframes and Phase 4a VP8 inter-frame video).

## Interface
`vp8_coeff_tree_decode(in_buf, in_len, state_io, probs, cfg, out_i16) -> i64`
- `in_buf` (`*const u8`, `in_len <= 1 MiB`): VP8 boolean-coded token partition bytes.
- `state_io` (`*mut u32[4]`): `[pos, value, range, bit_count]` (auto-initializes when `range == 0` with `in_len >= 2`, identical ABI to `img/vp8_bool_decode@0.0.0`).
- `probs` (`*const u8[1056]`): `coeff_probs[4][8][3][11]` token probability table (`1..255`).
- `cfg` (`*const u32[8]`): `[block_type (0..3), first_coeff (0..1), prev_ctx (0..2), dc_q (1..2048), ac_q (1..2048), 0, 0, 0]`.
- `out_i16` (`*mut i16[16]`): zeroed on entry; receives 16 dequantized `i16` coefficients in raster order (zigzag-unmapped via RFC 6386 §13.1).
- Returns `1` if any nonzero coefficient was decoded, `0` if all-zero (EOB), or `-1` on invalid parameters or zero probability.
