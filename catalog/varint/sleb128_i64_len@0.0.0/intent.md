# varint/sleb128_i64_len@0.0.0

Computes the exact signed LEB128 byte length (`1..10`) required to encode the 64-bit two's-complement signed integer `v` (DWARF / Wasm / Protobuf).

- Pure, straight-line, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
