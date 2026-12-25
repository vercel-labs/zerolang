# json/string_end

Scan an RFC 8259 JSON string starting with `"` (`0x22`) at `buf[0..len)`, rejecting unescaped control bytes `< 0x20` and invalid escapes while validating `\"`, `\\`, `\/`, `\b`, `\f`, `\n`, `\r`, `\t`, and `\uXXXX` (4 ASCII hex digits). Returns the byte offset immediately after the closing quote (`2..len`), or `-1` if invalid or unterminated.
