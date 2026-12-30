# varint/quic_varint_len@0.0.0

Computes the RFC 9000 §16 QUIC variable-length integer byte length for unsigned 64-bit `v`: returns `1` (`v < 2^6`), `2` (`v < 2^14`), `4` (`v < 2^30`), `8` (`v < 2^62`), or `0` if `v >= 2^62` (unrepresentable).

- Pure, straight-line, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
