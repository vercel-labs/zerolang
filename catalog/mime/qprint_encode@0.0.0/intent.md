# mime/qprint_encode@0.0.0

RFC 2045 §6.7 Quoted-Printable encode `[src, src + src_len)` into disjoint writable output buffer `[dst, dst + buf_len)` (`src_len <= buf_len`).

- Copies literal bytes (`0x09` HTAB, `0x20` SP, `0x21..0x3C`, `0x3E..0x7E`) verbatim.
- Encodes `'='` (`0x3D`), control bytes, and non-ASCII bytes (`>= 0x7F`) as uppercase `=XX`.
- Returns total bytes written, or `-1` if `src_len > buf_len` or `dst` capacity `buf_len` is insufficient.
- Verified and formally proved (including exact output length and write-frame bounds) on `x86_64`, `arm64`, and `wasm32`.
