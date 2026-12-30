# url/authority_end@0.0.0

Scan an RFC 3986 §3.2 authority slice `[buf, buf + len)` (immediately following `"//"`) and return the 0-based byte offset of the first authority terminator (`'/'`, `'?'`, or `'#'`), or `len` if none occurs.

- Pure, bounded loop (`<= len` iterations), zero stack bytes, verified and formally proved on `x86_64`, `arm64`, and `wasm32`.
