# uuid-arm64/v7_stamp@0.0.0

Stamps a 48-bit big-endian Unix millisecond timestamp (`buf[0..5]`), UUIDv7 version nibble (`0x70`), and RFC 9562 variant bits (`0x80`) in-place on a 16-byte writable buffer while preserving all 74 random bits.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
