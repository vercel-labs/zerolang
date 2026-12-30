# endian/read_u48_le@0.0.0

Reads a 6-byte little-endian unsigned 48-bit integer from `buf` (unaligned allowed) and zero-extends it to 64 bits (`0..281474976710655`).

- Pure, straight-line, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
