# json-arm64/unescape_str@0.0.0

Unescape an RFC 8259 §7 JSON string interior `[src, src + len)` (without surrounding quotes) into a disjoint caller-owned writable buffer `dst` of at least `len` bytes.

- Decodes `\"`, `\\`, `\/`, `\b`, `\f`, `\n`, `\r`, and `\t`.
- Rejects raw control bytes (`< 0x20`), unescaped quotation marks (`0x22`), trailing `\`, and unknown or `\u` escapes, returning `-1`.
- Returns exact decoded byte count (`0..len`) on success.
- Bounded loop (`<= len` iterations), zero stack bytes, zero callee-saved registers modified.
