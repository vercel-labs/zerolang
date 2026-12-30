# uuid/set_v5_bits@0.0.0

Stamps RFC 9562 UUIDv5 (SHA-1 name-based) version (`0b0101` in high nibble of byte 6) and RFC 9562 variant (`0b10` in top 2 bits of byte 8) in-place on a 16-byte writable buffer, preserving all other bits.

- Straight-line, zero stack bytes, zero callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
