# video/av1_intra_pred@0.0.0

AV1 §7.11.2 8-bit intra prediction for 4×4 and 8×8 blocks across `x86_64`, `arm64`, and `wasm32`.

- Signature: `(out[64], ref_in[40], mode, flags) -> 0 | -1`.
- `ref_in[40]` layout: `[0..15]` `above[0..15]` (`above` + above-right), `[16..31]` `left[0..15]` (`left` + below-left), `[32]` `above_left`, `[33..39]` reserved.
- `flags` (`0..7`): bit 0 = `is_8x8` (`0`: 4×4 writing 16 bytes row-major to `out[0..16)`; `1`: 8×8 writing 64 bytes row-major to `out[0..64)`), bit 1 = `have_above`, bit 2 = `have_left`.
- `mode` (`0..8`, exact AV1 §7.11.2 definitions):
  - `0 = DC_PRED` (both/above-only/left-only/128 fallback per `flags & 6`)
  - `1 = V_PRED`, `2 = H_PRED`
  - `3 = SMOOTH_PRED`, `4 = SMOOTH_V_PRED`, `5 = SMOOTH_H_PRED` (exact AV1 `sm_weights`: 4×4 `[255,149,85,64]`, 8×8 `[255,197,146,105,73,50,37,32]`)
  - `6 = PAETH_PRED`
  - `7 = D45_PRED`, `8 = D135_PRED`.
- Fails closed (`-1`) if `mode > 8` or `flags > 7`.
