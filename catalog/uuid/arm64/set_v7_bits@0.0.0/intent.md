# uuid-arm64/set_v7_bits@0.0.0

Stamps RFC 9562 UUIDv7 version (`0b0111` in the high nibble of byte 6) and RFC 9562 variant (`0b10` in the high 2 bits of byte 8) in-place on a caller-owned 16-byte buffer.

- Straight-line, zero stack bytes, zero callee-saved registers modified.
- Preserves the 48-bit timestamp prefix and all other bits of the 16-byte buffer, and accepts arbitrary 1-byte alignment in writable memory regions.
