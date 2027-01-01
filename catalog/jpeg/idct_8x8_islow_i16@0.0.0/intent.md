# jpeg/idct_8x8_islow_i16@0.0.0

Pinned IJG / `libjpeg-turbo` `jidctint.c` ISLOW 8×8 integer inverse DCT (`CONST_BITS = 13`, `PASS1_BITS = 2`, Loeffler 12-multiply fixed-point butterfly, `+128` level shift, `[0, 255]` clamp) across `x86_64`, `arm64`, and `wasm32`.

- Signature: `(coef_in[128], quant_in[128], out_u8[64], ws[288]) -> 0`
- `coef_in[128]`: `64 × i16` LE DCT coefficients in natural row-major 8×8 order.
- `quant_in[128]`: `64 × u16` LE quantization entries in natural row-major 8×8 order (supports 8-bit and 16-bit DQT).
- `out_u8[64]`: `64 × u8` reconstructed spatial samples (`0..255`).
- `ws[288]`: caller-owned scratch (`[0..255]` = `64 × i32` Pass 1 column outputs, `[256..287]` = `8 × i32` butterfly scratch — zero stack required on `arm64`).
- Bit-exact with `libjpeg-turbo` `jpeg_idct_islow` across all three architectures.
