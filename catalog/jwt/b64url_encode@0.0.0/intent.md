# jwt/b64url_encode@0.0.0

Encode `[src, src + src_len)` into unpadded RFC 4648 §5 / RFC 7515 Base64URL inside disjoint writable output buffer `[dst, dst + buf_len)` (shared-buffer 4-argument ABI `(dst, src, buf_len, src_len)`):

- Computes exact encoded length `enc_len = floor((src_len * 4 + 2) / 3)`.
- Returns `-1` without writing if `src_len > buf_len` or `enc_len > buf_len`.
- Emits `[A-Za-z0-9_-]` without `'='` padding and returns `enc_len` (`0..buf_len`).

Single-store bounded loop (`<= buf_len` iterations), zero stack bytes, verified and formally proved (`frame_outside(dst, 0, buf_len)` and return bounds `-1` or `0..buf_len`) on `x86_64`, `arm64`, and `wasm32`.
