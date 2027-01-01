# video/vp8_mb_mode_decide@0.0.0

Selects the optimal VP8 macroblock coding mode (Intra 16×16/4×4 vs Inter Last/Golden/AltRef/ZeroMV) using exact integer Lagrangian Rate-Distortion cost (`RD = distortion + ((lambda_q8 * rate_bits) >> 8) + ref_bias`) over `1..16` candidates, plus optional zero-residual skip-coefficient detection.

## Signature
`(candidates: ptr<u8>, n_cands: u64, rd_params: ptr<u8>, out_decision: ptr<u8>) -> i64`
- `candidates` (`read`, `align: 4`, `256` bytes): up to `16` candidate structs (`16` bytes each: `{ mode_id, ref_frame, distortion (0..16777215), rate_bits (0..65535) }`).
- `n_cands`: `1..16`.
- `rd_params` (`read`, `align: 4`, `24` bytes = `6 × u32`): `{ lambda_q8 (0..65535), intra_bias (0..65535), inter_bias (0..65535), skip_dist (0..16777215), skip_bits (0..65535), skip_enable (0|1) }`.
- `out_decision` (`write`, `align: 4`, `20` bytes = `5 × u32`): `{ best_index, best_mode_id, best_ref_frame, best_rd_cost, use_skip }`.
- Returns `best_index` (`0..n_cands-1`) on success, or `-1` on invalid parameters.
