# varint/quic_varint_peek_len@0.0.0

Returns the RFC 9000 §16 QUIC variable-length integer byte length (`1`, `2`, `4`, or `8`) from its first byte `b` (`1 << ((b & 0xff) >> 6)`).

- Pure, straight-line, 0 branches, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
