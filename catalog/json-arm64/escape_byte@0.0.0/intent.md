# json-arm64/escape_byte@0.0.0

Write the canonical RFC 8259 §7 JSON string encoding of an 8-bit unsigned byte into a caller-owned writable buffer of at least 6 bytes.

- Encodes `"`, `\`, `\b`, `\f`, `\n`, `\r`, `\t` as 2-byte escapes, all other control bytes `0x00..0x1F` as lowercase 6-byte `\u00xx`, and all remaining bytes verbatim (1 byte).
- Returns exact bytes written (`1`, `2`, or `6`).
- Straight-line, zero stack bytes, zero callee-saved registers modified.
