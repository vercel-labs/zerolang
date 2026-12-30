# varint/zigzag_encode_i64@0.0.0

ZigZag-encodes a 64-bit signed two's-complement bit pattern `v` into an unsigned 64-bit integer `(v << 1) ^ (v >>s 63)` (`0->0, -1->1, 1->2, -2->3, ...`).

- Pure, straight-line, 0 branches, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
