# video/vp8_ftx_4x4_wht_quant@0.0.0

Computes the exact libvpx VP8 4×4 forward integer DCT (`is_wht=0`, constants `2217` & `5352`) or 4×4 forward Walsh-Hadamard Transform (`is_wht=1`) followed by VP8 multiply-shift deadzone quantization (`((|c| + round) * quant_mul) >> 16`, clamped to `±2047`) and closed-loop dequantization (`q * dequant`), returning the nonzero coefficient count `nnz ∈ [0, 16]`.

## Signature
`(in_res: ptr<u8>, q_params: ptr<u8>, work: ptr<u8>, out_q_dq: ptr<u8>) -> i64`
- `in_res` (`read`, `align: 4`, `64` bytes): `16 × i32` 4×4 residual block.
- `q_params` (`read`, `align: 4`, `28` bytes = `7 × i32`): `{ is_wht (0|1), quant_dc_mul (1..65535), quant_ac_mul (1..65535), round_dc (0..4095), round_ac (0..4095), dequant_dc (1..4095), dequant_ac (1..4095) }`.
- `work` (`readwrite`, `align: 4`, `64` bytes): 16 `i32` intermediate row-pass scratch.
- `out_q_dq` (`write`, `align: 4`, `128` bytes): `[0..63]` = `16 × i32` quantized coefficients, `[64..127]` = `16 × i32` dequantized coefficients.
- Returns `nnz` (`0..16`) on success, or `-1` on invalid parameters.
