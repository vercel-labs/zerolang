# ulid-arm64/is_valid_str@0.0.0

Validates a byte buffer as a 26-character case-insensitive Crockford Base32 ULID string (`buf[0]` in `'0'..'7'`, `buf[1..25]` in Crockford Base32 excluding `I`, `L`, `O`, `U`), returning `1` when valid and `0` otherwise.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
