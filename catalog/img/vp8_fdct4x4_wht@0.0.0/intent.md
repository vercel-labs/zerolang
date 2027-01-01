# img/vp8_fdct4x4_wht@0.0.0

Exact `libvpx`/`libwebp` VP8 4×4 integer forward DCT (`C_S = 2217`, `C_C = 5352`) and 4×4 forward Walsh-Hadamard transform (Y2 DC block, exact transpose inverse of `img/vp8_idct4x4_wht@0.0.0`) across `x86_64`, `arm64`, and `wasm32`. Uses full 64-bit intermediate products on all 3 architectures (including `i64` on `wasm32`) for bit-exact parity across the full `i16` input domain.

- Signature: `(in_i16[32], out_i16[32], mode, scratch[64]) -> 0 | -1`
- `mode = 0`: VP8 4×4 forward DCT (horizontal pass into `i32 scratch[16]` with `+14500 >> 12` / `+7500 >> 12`, vertical pass into `i16 out_i16[16]` with `+7 >> 4`, `+12000 >> 16 + (d1 != 0)`, `+51000 >> 16`).
- `mode = 1`: VP8 4×4 forward WHT (horizontal pass into `i32 scratch[16]`, vertical pass with `>> 1` into `i16 out_i16[16]`).
- Fails closed (`-1`, leaving outputs untouched) on `mode > 1`.
