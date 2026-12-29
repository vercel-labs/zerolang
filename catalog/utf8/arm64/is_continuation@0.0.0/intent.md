# utf8-arm64/is_continuation@0.0.0

Classifies whether an unsigned 8-bit byte is a UTF-8 continuation byte (`0x80..0xbf`, i.e., `(byte & 0xc0) == 0x80`), returning `1` if so and `0` otherwise.

- Straight-line, zero stack bytes, zero callee-saved registers modified.
- Pure register-only routine with no memory accesses.
