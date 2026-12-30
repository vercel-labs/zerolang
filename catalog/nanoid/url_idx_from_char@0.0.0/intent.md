# nanoid/url_idx_from_char@0.0.0

Inverse of `nanoid/url_char_from_idx`: maps a URL-safe NanoID ASCII byte `ch` (`0..255`) to its 6-bit index (`'A'..'Z' -> 0..25`, `'a'..'z' -> 26..51`, `'0'..'9' -> 52..61`, `'-' -> 62`, `'_' -> 63`), or `-1` if `ch` is not in the alphabet.

- Pure, straight-line, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
