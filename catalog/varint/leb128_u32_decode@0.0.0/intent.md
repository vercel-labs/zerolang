# varint/leb128_u32_decode@0.0.0

Decodes an unsigned 32-bit LEB128 varint (1..5 bytes, 5th byte `<= 0x0f`) from `buf[0..len)`, returning the decoded value (`0..0xffffffff`) or `-1` (`0xffffffffffffffff`) on truncation or overflow.

- Pure, straight-line, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
