# json-arm64/escaped_len@0.0.0

Compute the exact byte length required to encode `[buf, buf + len)` as an RFC 8259 §7 JSON string body (without surrounding quotes).

- Counts 2 bytes for `"`, `\`, `\b`, `\f`, `\n`, `\r`, `\t`; 6 bytes for other control bytes `0x00..0x1F` (`\u00xx`); and 1 byte for all remaining bytes.
- Pure, bounded loop (`<= len` iterations), zero stack bytes, zero callee-saved registers modified.
