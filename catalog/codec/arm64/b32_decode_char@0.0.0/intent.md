# codec-arm64/b32_decode_char@0.0.0

Decode a strict RFC 4648 §6 Base32 ASCII symbol (`'A'..'Z' -> 0..25`, `'2'..'7' -> 26..31`) to its 5-bit unsigned value, returning `-1` for all other bytes (including lowercase, `'0'`, `'1'`, `'8'`, `'9'`, and `'='`).

- Pure, straight-line, zero stack bytes, zero callee-saved registers modified.
