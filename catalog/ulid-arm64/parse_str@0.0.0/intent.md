# ulid-arm64/parse_str@0.0.0

Parses a 26-byte case-insensitive Crockford Base32 ULID string (`src[0]` in `'0'..'7'`, rejecting `I`/`L`/`O`/`U`) into a 16-byte big-endian ULID buffer, returning `1` on success and `0` on invalid input without modifying `dst`.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
