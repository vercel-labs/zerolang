# json-arm64/is_ws@0.0.0

Classify whether an 8-bit unsigned byte is RFC 8259 §2 JSON insignificant whitespace (`0x20` space, `0x09` horizontal tab, `0x0A` line feed, or `0x0D` carriage return).

- Returns `1` if `byte` is JSON whitespace, `0` otherwise.
- Pure, straight-line, zero stack bytes, zero callee-saved registers modified.
