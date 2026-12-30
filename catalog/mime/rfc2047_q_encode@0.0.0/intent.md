# mime/rfc2047_q_encode@0.0.0

RFC 2047 §4.2 / §5 Q-encode `[src, src + src_len)` into disjoint writable output buffer `[dst, dst + buf_len)` (`src_len <= buf_len`).

- Encodes ASCII space `' '` (`0x20`) as `'_'` (`0x5F`).
- Copies RFC 2047 §5 phrase-safe bytes (`ALPHA`, `DIGIT`, `!`, `*`, `+`, `-`, `/`) verbatim.
- Encodes all other bytes (including `'='`, `'?'`, `'_'`, control, and non-ASCII bytes) as uppercase `=XX`.
- Returns total bytes written, or `-1` if `src_len > buf_len` or `dst` capacity `buf_len` is insufficient.
- Verified and formally proved on `x86_64`, `arm64`, and `wasm32`.
