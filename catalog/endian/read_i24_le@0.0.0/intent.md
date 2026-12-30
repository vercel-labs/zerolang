# endian/read_i24_le@0.0.0

Reads a 3-byte little-endian signed 24-bit integer from `src` (unaligned allowed) and sign-extends it to 64 bits.

- Pure, straight-line, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
