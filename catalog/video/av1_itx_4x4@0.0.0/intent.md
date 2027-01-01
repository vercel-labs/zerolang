# video/av1_itx_4x4@0.0.0

AV1 §7.13.2 exact 4×4 2D inverse transforms (all 16 lossy `tx_type` modes `0..15` plus lossless `WHT_WHT = 16`) with 8-bit clamped pixel reconstruction (`clamp(pred + res, 0, 255)`) across `x86_64`, `arm64`, and `wasm32`.

- Signature: `(out[16], pred[16], coeff[32], tx_type) -> 0 | -1`.
- `coeff[32]`: 16 × `i16` LE dequantized transform coefficients (row-major).
- `pred[16]`: 16 × `u8` predicted pixels (row-major); `out[16]`: 16 × `u8` reconstructed pixels.
- `tx_type` (`0..16`):
  - `0..15`: exact AV1 §7.13.2 combinations of 1D `DCT4` (`cosbit=12`: 2896, 1567, 3784), `ADST4` / `FLIPADST4` (1321, 2482, 3344, 3803), and `IDTX4` (5793), row pass followed by column pass and `round_shift(val, 4)`.
  - `16 = WHT_WHT`: AV1 §7.13.2.1 exact lossless 4×4 inverse Walsh-Hadamard transform (input `>> 2`, row + col butterfly, no post-shift).
- Fails closed (`-1`) if `tx_type > 16`.
