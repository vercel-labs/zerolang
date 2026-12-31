# llm/dot_q8_0_q8_0@0.0.0

Computes the GGML quantized `Q8_0 × Q8_0` dot product of two `nb`-block vectors (`0 <= nb <= 120`, 34 bytes per block: little-endian IEEE-754 binary16 scale `d` at bytes `0..1` followed by 32 signed `int8` quants `qs[0..31]` at bytes `2..33`), returning the exact IEEE-754 `f32` bit pattern as `u32`.

For each block `b in [0, nb)`:
- `dw = f16_to_f32(w[b].d)`, `dx = f16_to_f32(x[b].d)` (exact across all 65,536 binary16 inputs: normals, ±0, all 2,046 subnormals, ±Inf, NaN).
- `isum = sum_{j=0}^{31} int32(int8(w[b].qs[j])) * int32(int8(x[b].qs[j]))`.
- `acc = acc + (dw * dx) * float32(isum)` in IEEE-754 RNE `f32`, starting from `+0.0f`.
