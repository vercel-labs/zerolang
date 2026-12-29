# codec-arm64/zigzag_decode_u64@0.0.0

Decodes an unsigned 64-bit Protobuf/CBOR ZigZag integer back to its two’s-complement 64-bit bit pattern `(u >>> 1) ^ -(u & 1)` (exact inverse of `codec/zigzag_encode_i64`).

- 0 stack bytes, 0 callee-saved registers modified, table-free.
