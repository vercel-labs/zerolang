# uuid-arm64/is_valid_simple@0.0.0

Validates a byte buffer as a 32-byte unhyphenated case-insensitive hexadecimal UUID string (`[0-9A-Fa-f]{32}`), returning `1` or `0`.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
