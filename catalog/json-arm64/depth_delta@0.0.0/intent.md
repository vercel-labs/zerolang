# json-arm64/depth_delta@0.0.0

Compute the RFC 8259 §2 JSON container nesting depth delta for an 8-bit unsigned byte.

- Returns `+1` for `'{'` (`0x7B`) or `'['` (`0x5B`), `-1` for `'}'` (`0x7D`) or `']'` (`0x5D`), and `0` for all other bytes.
- Pure, straight-line, zero stack bytes, zero callee-saved registers modified.
