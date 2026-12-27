# codec-arm64/hex_nibble@0.0.0

Decode a single ASCII hexadecimal digit (`'0'..'9' -> 0..9`, `'A'..'F' -> 10..15`, `'a'..'f' -> 10..15`) to its 4-bit unsigned nibble value, returning `-1` for all other bytes.

- Pure, straight-line, zero stack bytes, zero callee-saved registers modified.
