# url/host_is_ipv6_literal@0.0.0

Check whether `[buf, buf + len)` is a syntactically well-formed RFC 3986 §3.2.2 bracketed IPv6 host literal (`"[" ... "]"`):

- Requires `len >= 4`, `buf[0] == '['`, `buf[len - 1] == ']'`.
- Every interior byte in `[1, len - 1)` must be in `[0-9A-Fa-f:.]`, and at least one interior byte must be `':'`.
- Returns `1` if valid, else `0`.
- Pure, bounded loop (`<= len` iterations), zero stack bytes, verified and formally proved on `x86_64`, `arm64`, and `wasm32`.
