# uuid-arm64/set_v8_bits@0.0.0

Stamps RFC 9562 UUIDv8 custom version (`0b1000` in high nibble of byte 6) and RFC 9562 variant (`0b10` in top 2 bits of byte 8) in-place on a 16-byte buffer, preserving all 122 custom bits.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
