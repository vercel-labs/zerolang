# url/percent_encode@0.0.0

Percent-encode `[src, src + src_len)` per RFC 3986 §2.1 into a disjoint caller-owned writable buffer `dst` of `buf_len` bytes (both `dst` and `src` span `buf_len` bytes, with `src_len <= buf_len`).

- RFC 3986 §2.3 unreserved bytes (`[A-Za-z0-9._~-]`) are copied verbatim.
- All other bytes are encoded as `%XX` using uppercase ASCII hex digits (`0-9`, `A-F`).
- Fails closed returning `-1` if `src_len > buf_len` or if `buf_len` cannot hold the encoded output (never writing outside `[dst, dst + buf_len)`).
- Bounded loop (`<= buf_len` iterations), zero stack bytes, verified and formally proved on `x86_64`, `arm64`, and `wasm32`.
