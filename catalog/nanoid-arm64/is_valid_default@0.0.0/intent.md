# nanoid-arm64/is_valid_default@0.0.0

Validates a byte buffer as a default 21-character URL-safe NanoID (`len == 21`, all bytes in `A-Za-z0-9_-`), returning `1` or `0`.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
