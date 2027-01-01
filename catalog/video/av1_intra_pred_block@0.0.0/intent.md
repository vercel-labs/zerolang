# video/av1_intra_pred_block@0.0.0

Generates AV1 §7.11 intra prediction blocks (`4×4`, `8×8`, or `16×16` via `bs_log2 ∈ {2, 3, 4}`) across 8 AV1 intra modes: `0=DC_PRED`, `1=V_PRED`, `2=H_PRED`, `3=PAETH_PRED`, `4=SMOOTH_PRED`, `5=SMOOTH_V_PRED`, `6=SMOOTH_H_PRED`, and `7=D45_PRED` (`[1, 2, 1]` 45° diagonal).

## Signature
`(ref: ptr<u8>, bs_log2: u64, mode: u64, out: ptr<u8>) -> i64`
- `ref` (`read`, `align: 1`, `64` bytes): `ref[0]=top_left`, `ref[1..32]=above[0..31]`, `ref[33..63]=left[0..30]`.
- `bs_log2`: block log2 size (`2`→4×4, `3`→8×8, `4`→16×16).
- `mode`: intra mode (`0..7`).
- `out` (`write`, `align: 1`, `256` bytes): tightly packed `N × N` predicted bytes.
- Returns `N * N` (`16`, `64`, or `256`) on success, or `-1` on invalid parameters.
