# img/vp8_intra_pred_16x16_4x4@0.0.1

Complete RFC 6386 §12.2 & §12.3 VP8 intra predictor supporting all 14 prediction modes across `16×16` luma (`DC`/`V`/`H`/`TM`), `8×8` chroma (`DC`/`V`/`H`/`TM`), and `4×4` sub-blocks (`B_DC`, `B_TM`, `B_VE`, `B_HE`, `B_LD`, `B_RD`, `B_VR`, `B_VL`, `B_HD`, `B_HU`) across `x86_64`, `arm64`, and `wasm32`. Patch `0.0.1` aligns `B_VL_PRED` bottom-right pixels `B[2][3] = avg3(A[4], A[5], A[6])` and `B[3][3] = avg3(A[5], A[6], A[7])` with RFC 6386 §12.3 / `libvpx` (`vpx_d63e_predictor_4x4`).

- Signature: `(above[24], left[16], top_left, dst[256], block_size, mode) -> 0 | -1`
- `block_size`: `4`, `8`, or `16`. `top_left`: `0..255`.
- `mode`: `0..3` for `block_size ∈ {8, 16}` (`0=DC, 1=V, 2=H, 3=TM`); `0..9` for `block_size == 4` (`0=B_DC, 1=B_TM, 2=B_VE, 3=B_HE, 4=B_LD, 5=B_RD, 6=B_VR, 7=B_VL, 8=B_HD, 9=B_HU`).
- Writes `block_size × block_size` predicted bytes row-major into `dst[0 .. block_size² - 1]`. Fails closed (`-1`) on invalid `block_size`, `top_left > 255`, or out-of-range `mode`.
