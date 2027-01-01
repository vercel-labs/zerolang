# img/vp8_quantize_4x4@0.0.0

VP8 4×4 block quantizer and local dequantizer (RFC 6386 §14.1–§14.2 encoder quantization with configurable DC/AC step sizes, rounding/deadzone biases, and `first_coeff` DC skip for Y-with-Y2 macroblocks) across `x86_64`, `arm64`, and `wasm32`. Produces raster-order quantized coefficients clamped to `[-2047, 2047]` (for `img/vp8_coeff_tree_encode@0.0.0`) and clamped `i16` dequantized coefficients (for drift-free local reconstruction via `img/vp8_idct4x4_wht@0.0.0`).

- Signature: `(coef_in[32], cfg[32], qcoef_out[32], dqcoef_out[32]) -> nz_count (0..16) | -1`
- `cfg[32]` (`8 × u32` LE): `[0] dc_q (1..2048)`, `[4] ac_q (1..2048)`, `[8] dc_bias (0..dc_q-1)`, `[12] ac_bias (0..ac_q-1)`, `[16] first_coeff (0..1)`, `[20..31]` reserved (`0`).
- For each index `i = 0..15`: if `i < first_coeff`, writes `0` to both outputs; otherwise computes `mag = min(2047, (|coef_in[i]| + bias) / q)`, `qval = sign(coef_in[i]) * mag`, `dqval = clamp_i16(qval * q)`.
- Returns count of nonzero quantized coefficients (`0..16`) or `-1` on invalid `cfg` (leaving outputs untouched).
