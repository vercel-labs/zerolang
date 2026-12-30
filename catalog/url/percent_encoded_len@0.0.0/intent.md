# url/percent_encoded_len@0.0.0

Compute the exact byte length of the RFC 3986 §2.1 percent-encoding of `[buf, buf + len)`.

- Each RFC 3986 §2.3 unreserved byte (`[A-Za-z0-9._~-]`) contributes `1` byte; every other byte contributes `3` bytes (`%XX`).
- Pure, bounded loop (`<= len` iterations), zero stack bytes, verified and formally proved on `x86_64`, `arm64`, and `wasm32`.
