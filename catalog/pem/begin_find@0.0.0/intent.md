# pem/begin_find@0.0.0

Scan `[buf, buf + len)` to locate the start byte offset of the first RFC 7468 §2 pre-encapsulation boundary prefix `"-----BEGIN "` at the start of a line (offset `0` or immediately following `'\n'`).

- Returns the byte offset (`0..len-11`) if found, or `-1` if absent.

Pure, zero-lookahead bounded loop (`<= len` iterations), zero stack bytes, verified and formally proved on `x86_64`, `arm64`, and `wasm32`.
