# img/vp8_loop_filter_mb@0.0.0

Exact RFC 6386 §15 VP8 in-loop deblocking filter (both **Normal** 6-tap macroblock / 4-tap sub-block edge filter with `filter_mask` + `hev_mask`, and **Simple** 4-tap edge filter) operating on strided 8-bit luma/chroma planes across vertical or horizontal edges (`edge_len` 1..16 pixels) across `x86_64`, `arm64`, and `wasm32`. Shared 1:1 between Phase 1 Lossy WebP keyframe decode and Phase 4a VP8 video decode.

- Signature: `(plane, plane_len, cfg[40]) -> pixels_filtered | -1`
- `cfg[40]` (`10 × u32` LE):
  - `[0]` `stride` (`8..4096`), `[4]` `edge_base` (byte offset of `q0` at pixel `0` along the edge), `[8]` `edge_len` (`1..16`: `16` for luma, `8` for chroma), `[12]` `is_horiz` (`0` = vertical edge: taps along `±1`, step along `stride`; `1` = horizontal edge: taps along `±stride`, step along `1`), `[16]` `is_mb_edge` (`0` = 4-tap subblock edge, `1` = 6-tap MB edge), `[20]` `is_simple` (`0` = normal RFC 6386 filter, `1` = simple filter), `[24]` `blimit` (`0..255`), `[28]` `limit` (`0..255`), `[32]` `hev_thresh` (`0..255`), `[36]` `reserved` (`0`).
- Exact RFC 6386 §15.2–§15.3 signed saturating arithmetic (`c(v) = clamp(v, -128, 127)`, `u(v) = clamp(v, 0, 255)`). Returns count of filtered edge positions (`0..edge_len`) or `-1` on invalid config / OOB.
