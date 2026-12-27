# uuid-arm64/is_valid_str@0.0.0

Validates a byte buffer as a 36-byte case-insensitive hyphenated RFC 9562 UUID string (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`), returning `1` when valid and `0` otherwise.

- Pure, bounded 32-iteration nibble loop, zero stack bytes, zero callee-saved registers modified.
- Bounds-checks `len == 36` before loading bytes `[0, 36)`.
