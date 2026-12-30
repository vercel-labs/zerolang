# sh/assign_eq_off@0.0.0

Validate a POSIX §2.10.2 shell assignment word prefix `NAME=...` (`[A-Za-z_][A-Za-z0-9_]*=`) at the start of `[buf, buf + len)` and return the 0-based byte offset of `'='` (`1..len-1`), or `-1` if absent or malformed.

Pure, bounded loop (`<= len` iterations), zero stack bytes, verified and formally proved on `x86_64`, `arm64`, and `wasm32`.
