# json-arm64/is_key_sep@0.0.0

Classify whether an 8-bit unsigned byte is the RFC 8259 §2 JSON object name-separator (`0x3A`, `':'`).

- Returns `1` if `byte == 0x3A`, `0` otherwise.
- Pure, straight-line, zero stack bytes, zero callee-saved registers modified.
