# video/av1_tx_4x4_16x16_add@0.0.0

Computes exact AV1 Bitstream Specification §7.13 separable 2D integer inverse transforms across all 16 AV1 `TX_TYPE` combinations (`tx_row, tx_col ∈ {0=DCT, 1=ADST, 2=FLIPADST, 3=IDTX}` using exact 12-bit butterfly constants `2896, 1567, 3784, 1321, 2482, 3344, 3803, 5793` and exact `rowShift=0, colShift=4` rounding) for `n_blocks ∈ [1, 16]` `4×4` transform units (`4×4`, `8×8`, `16×16`), adding the residual to `pred` and clamping to `[0, 255]`.

## Signature
`(coeffs: ptr<u8>, pred: ptr<u8>, work: ptr<u8>, n_blocks: u64, tx_type_packed: u64, out_recon: ptr<u8>) -> i64`
- `coeffs` (`read`, `align: 4`, `1024` bytes): up to 16 blocks × 16 `i32` transform coefficients.
- `pred` (`read`, `align: 1`, `256` bytes): up to 16 blocks × 16 `u8` predicted samples.
- `work` (`readwrite`, `align: 4`, `64` bytes): 16 `i32` intermediate row-pass scratch.
- `n_blocks`: number of `4×4` blocks (`1..16`).
- `tx_type_packed`: `(tx_col << 2) | tx_row` (`0..15`).
- `out_recon` (`write`, `align: 1`, `256` bytes): reconstructed clamped `[0, 255]` samples.
- Returns `n_blocks * 16` on success, or `-1` on invalid parameters.
