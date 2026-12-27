# json-arm64/string_end@0.0.0

Scan an RFC 8259 JSON string starting with `"` (`0x22`) at `buf[0..len)`, rejecting unescaped control bytes `< 0x20` and invalid escapes while validating `\"`, `\\`, `\/`, `\b`, `\f`, `\n`, `\r`, `\t`, and `\uXXXX` (4 ASCII hex digits). Returns the byte offset immediately after the closing quote (`2..len`), or `-1` if invalid or unterminated.

- ABI: AAPCS64 `zerolang-leaf-arm64-v1` (`x0` = `buf`, `x1` = `len` -> `x0` = `end_offset`).
- Clobbers `x0..x7` and flags; preserves `x8..x30` and `sp`.
- Code size: 240 bytes.
- Parity counterpart of `json/string_end@0.0.0`.
