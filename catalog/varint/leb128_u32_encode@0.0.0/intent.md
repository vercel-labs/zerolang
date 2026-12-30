# varint/leb128_u32_encode@0.0.0

Encodes the low 32 bits of unsigned `v` as canonical unsigned LEB128 (1..5 bytes) into `dst[0..5)`, returning the exact number of bytes written (`1..5`).

- Straight-line, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
