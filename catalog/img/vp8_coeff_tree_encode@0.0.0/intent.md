# img/vp8_coeff_tree_encode@0.0.0

Exact RFC 6386 §13.2–§13.4 VP8 4×4 DCT/WHT coefficient token-tree encoder across `x86_64`, `arm64`, and `wasm32`. Exact encoder dual of `img/vp8_coeff_tree_decode@0.0.0` (sharing the exact same `state_io[16]` boolean coder ABI as `img/vp8_bool_encode@0.0.0`).

## Interface
`vp8_coeff_tree_encode(out_buf, out_cap, state_io[16], probs[1056], cfg[32], qcoef_in[32]) -> has_nz (0..1) | -1`
- `out_buf` (`*mut u8`, `out_cap <= 1 MiB`): VP8 boolean-coded token partition output buffer (readwrite for backward carry propagation).
- `state_io` (`*mut u32[4]`): `[byte_pos, bottom, range, bit_count]` (auto-initializes when `range == 0`: `byte_pos=0, bottom=0, range=255, bit_count=24`; identical ABI to `img/vp8_bool_encode@0.0.0`).
- `probs` (`*const u8[1056]`): `coeff_probs[4][8][3][11]` token probability table (`1..255`).
- `cfg` (`*const u32[8]`): `[block_type (0..3), first_coeff (0..1), prev_ctx (0..2), 0, 0, 0, 0, 0]`.
- `qcoef_in` (`*const i16[16]`): 16 quantized `i16` coefficients in raster order (zigzag-scanned via RFC 6386 §13.1, magnitudes `<= 2114`).
- Returns `1` if any active coefficient was nonzero, `0` if all-zero (EOB emitted), or `-1` on invalid parameters, `|qcoef| > 2114`, zero probability, or output overflow.
