# nanoid-arm64/is_valid_str@0.0.0

Validates a byte buffer as a non-empty NanoID string whose bytes all belong to the URL-safe alphabet (`A-Z`, `a-z`, `0-9`, `-`, `_`), returning `1` or `0`.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
