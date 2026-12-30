# xml/unescape_text@0.0.0

Decode XML 1.0 text in `[src, src + len)` into disjoint `[dst, dst + len)`, expanding predefined entities (`&lt;`, `&gt;`, `&amp;`, `&quot;`, `&apos;`) and XML 1.0 §2.2 ASCII numeric character references (`&#9;`, `&#10;`, `&#13;`, `&#32;..&#127;`, `&#x9;..&#x7F;`).

- Rejects raw `'<'`, bare `'&'`, unknown or unterminated entities, and out-of-range/illegal character references.
- Returns the number of bytes written (`0..len`) on success, or `-1` on invalid input.
- Pure memory write to `[dst, dst + len)` only, single bounded loop (`<= len` iterations), zero stack bytes.
