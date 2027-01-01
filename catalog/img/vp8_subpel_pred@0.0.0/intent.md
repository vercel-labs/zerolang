# img/vp8_subpel_pred@0.0.0

Exact RFC 6386 §18.3 six-tap and §18.4 bilinear separable 2D sub-pixel motion-compensated predictor for VP8 inter-frame luma (`16×16`, `16×8`, `8×16`, `8×8`, `4×4`) and chroma (`8×8`, `4×4`) blocks across `x86_64`, `arm64`, and `wasm32`.

- Signature: `(src, src_len, dst, dst_len, cfg[36], scratch[512]) -> 0 | -1`
- `src` (`*const u8`, `src_len <= 16 MiB`): reference frame plane (with extended borders).
- `dst` (`*mut u8`, `dst_len <= 16 MiB`): destination frame plane.
- `cfg[36]` (`9 × u32` LE):
  - `[0]` `src_stride` (`4..4096`)
  - `[4]` `src_off` (byte offset of top-left `(0, 0)` reference pixel in `src`)
  - `[8]` `dst_stride` (`4..4096`)
  - `[12]` `dst_off` (byte offset of top-left `(0, 0)` output pixel in `dst`)
  - `[16]` `w` (`4`, `8`, or `16`)
  - `[20]` `h` (`4`, `8`, or `16`)
  - `[24]` `mx` (`0..7`, horizontal 1/8-pel offset)
  - `[28]` `my` (`0..7`, vertical 1/8-pel offset)
  - `[32]` `is_bilinear` (`0` = RFC 6386 §18.3 six-tap, `1` = RFC 6386 §18.4 bilinear)
- `scratch[512]`: intermediate clamped horizontal-pass `u8` buffer (`[0..335]`, stride `16`, up to `21 × 16` bytes) plus tap workspace (`[384..439]`).
- Horizontal pass rounds `(sum + 64) >> 7` and clamps to `[0, 255]` before the vertical pass (matching `libvpx` bit-for-bit).
- Fails closed (`-1`, leaving `dst` untouched) on invalid dimensions/offsets/subpel/mode or any wraparound / out-of-bounds source or destination window.
