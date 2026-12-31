# llm/dot_q4_0_q8_0@0.0.0

Computes the GGML quantized `Q4_0 × Q8_0` dot product of `nb` blocks (`0 <= nb <= 120`), returning the exact IEEE-754 `f32` bit pattern as `u32`.

- `w` holds `nb` `Q4_0` blocks (18 bytes each): little-endian binary16 scale `d` at bytes `0..1`, followed by 16 packed bytes `qs[0..15]` in GGML split-half layout: low nibble `(qs[j] & 0xf) - 8` pairs with `x.qs[j]`, high nibble `(qs[j] >> 4) - 8` pairs with `x.qs[16 + j]`.
- `x` holds `nb` `Q8_0` blocks (34 bytes each): little-endian binary16 scale `d` at bytes `0..1`, followed by 32 signed `int8` quants `qs[0..31]`.
- Exact 65,536-input binary16 scale decoding (normals, ±0, all 2,046 subnormals, ±Inf, NaN) and IEEE-754 RNE `f32` accumulation starting from `+0.0f`.
