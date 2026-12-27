# nanoid-arm64/is_url_char@0.0.0

Tests whether an unsigned byte `ch` (`0..255`) belongs to the 64-character URL-safe NanoID alphabet (`A-Z`, `a-z`, `0-9`, `-`, `_`), returning `1` or `0`.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
