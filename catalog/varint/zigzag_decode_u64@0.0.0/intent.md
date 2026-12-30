# varint/zigzag_decode_u64@0.0.0

ZigZag-decodes an unsigned 64-bit integer `z` into its signed 64-bit two's-complement bit pattern `(z >>u 1) ^ -(z & 1)` (`0->0, 1->-1, 2->1, 3->-2, ...`).

- Pure, straight-line, 0 branches, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
