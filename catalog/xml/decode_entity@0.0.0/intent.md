# xml/decode_entity@0.0.0

Decode a complete XML 1.0 predefined entity (`&lt;`, `&gt;`, `&amp;`, `&quot;`, `&apos;`) or numeric character reference (`&#[0-9]+;`, `&#[xX][0-9A-Fa-f]+;`) spanning all of `[buf, buf + len)`.

- Enforces XML 1.0 §2.2 legal Unicode scalar values (`0x09`, `0x0a`, `0x0d`, `0x20..0xd7ff`, `0xe000..0xfffd`, `0x10000..0x10ffff`).
- Returns the decoded Unicode scalar (`0x09..0x10ffff`) on success, or `-1` if unknown, malformed, out of range, or illegal XML 1.0 Char.
- Pure, single bounded loop (`<= len` iterations), zero stack bytes.
