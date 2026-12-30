# mime/qprint_encoded_len@0.0.0

Compute the exact byte length of RFC 2045 §6.7 Quoted-Printable encoding (without soft line wraps) over `[buf, buf + len)`.

- Literal bytes (`0x09` HTAB, `0x20` SP, `0x21..0x3C`, `0x3E..0x7E`) contribute `1` byte.
- `'='` (`0x3D`), control bytes, and non-ASCII bytes (`>= 0x7F`) contribute `3` bytes (`=XX`).
- Pure, bounded loop (`<= len` iterations), zero stack bytes, verified and formally proved on `x86_64`, `arm64`, and `wasm32`.
