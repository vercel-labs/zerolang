# pem/body_decode@0.0.0

Decode an RFC 7468 §2 / RFC 4648 §3.5 canonical PEM Base64 body `[src, src + len)` into disjoint writable output buffer `[dst, dst + len)`:

- Skips ASCII whitespace (`SP`, `HT`, `LF`, `CR`).
- Decodes standard Base64 (`[A-Za-z0-9+/]`) with strict trailing `=` / `==` padding, rejecting non-zero unused trailing bits, non-whitespace characters after padding, invalid characters, and non-multiple-of-4 non-whitespace counts.
- Returns decoded byte count (`0..len`), or `-1` on invalid input.

Single-store bounded loop (`<= len` iterations), zero stack bytes, verified and formally proved (`frame_outside(dst, 0, len)` and return bounds `-1` or `0..len`) on `x86_64`, `arm64`, and `wasm32`.
