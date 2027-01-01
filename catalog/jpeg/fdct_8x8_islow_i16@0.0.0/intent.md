# jpeg/fdct_8x8_islow_i16@0.0.0

Pinned IJG / `libjpeg-turbo` `jfdctint.c` ISLOW 8×8 integer Forward DCT with `-128` level shift and exact symmetric round-to-nearest quantization across `x86_64`, `arm64`, and `wasm32`.

- Signature: `(pixels_u8[64], quant_in[128], coef_out[128], ws[288]) -> 0 | -1`
- `pixels_u8[64]`: `64 × u8` row-major spatial samples (`0..255`).
- `quant_in[128]`: `64 × u16` LE natural-order quantization entries (`1..65535`; fails closed `-1` if any entry is `0`).
- `coef_out[128]`: `64 × i16` LE quantized DCT coefficients in natural row-major 8×8 order.
- `ws[288]`: caller-owned scratch (`[0..255]` = `64 × i32` Pass 1 row outputs, `[256..287]` = `8 × i32` Pass 2 column buffer — zero stack required on `arm64`).
- Bit-exact with `libjpeg-turbo` `jpeg_fdct_islow` + symmetric rounding across all three architectures (`0` coefficient error vs IEEE-1180 float FDCT on standard test blocks).
