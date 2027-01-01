# img/vp8_idct4x4_wht@0.0.0

Exact RFC 6386 §14.3 4×4 integer inverse DCT (`cospi8sqrt2minus1 = 20091`, `sinpi8sqrt2 = 35468`) and §14.4 4×4 inverse Walsh-Hadamard transform (Y2 DC block) across `x86_64`, `arm64`, and `wasm32`. Shared 1:1 between Phase 1 Lossy WebP keyframe decode and Phase 4a VP8 video decode.

- Signature: `(coef_in[32], out_i16[32], mode, scratch[64]) -> 0 | -1`
- `mode = 0`: RFC 6386 §14.3 4×4 IDCT (vertical pass into `i32 scratch[16]`, horizontal pass with `(x + 4) >> 3` rounding into `i16 out_i16[16]`).
- `mode = 1`: RFC 6386 §14.4 4×4 IWHT (vertical pass into `i32 scratch[16]`, horizontal pass with `(x + 3) >> 3` rounding into `i16 out_i16[16]`).
- Fails closed (`-1`) on `mode > 1`. Bit-exact (`0`-LSB error) with `libvpx` and `libwebp`.
