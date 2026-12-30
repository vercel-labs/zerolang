# tls/server_hello_is_hrr@0.0.0

RFC 8446 §4.1.3 HelloRetryRequest detector: returns `1` if `[buf, buf + len)` (`len >= 34`) begins with legacy version `0x0303` followed by the canonical 32-byte `SHA-256("HelloRetryRequest")` magic random (`cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c`), else `0`.

Pure leaf, 0 stack bytes.
