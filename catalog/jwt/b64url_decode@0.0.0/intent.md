# jwt/b64url_decode@0.0.0

Decode an unpadded RFC 4648 §5 / RFC 7515 canonical Base64URL segment `[src, src + len)` into disjoint writable output buffer `[dst, dst + len)`:

- Rejects `len % 4 == 1`, any character outside `[A-Za-z0-9_-]` (including `'+'`, `'/'`, `'='`, and whitespace), and non-zero unused trailing bits.
- Returns decoded byte count (`0..len`), or `-1` on invalid input.

Single-store bounded loop (`<= len` iterations), zero stack bytes, verified and formally proved (`frame_outside(dst, 0, len)` and return bounds `-1` or `0..len`) on `x86_64`, `arm64`, and `wasm32`.
