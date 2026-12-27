# json-arm64/needs_escape@0.0.0

Classify whether an 8-bit unsigned byte must be escaped inside an RFC 8259 §7 JSON string: control bytes (`0x00..0x1F`), quotation mark (`0x22`, `"`), or reverse solidus (`0x5C`, `\`).

- Returns `1` if `byte` requires escaping, `0` otherwise.
- Pure, straight-line, zero stack bytes, zero callee-saved registers modified.
