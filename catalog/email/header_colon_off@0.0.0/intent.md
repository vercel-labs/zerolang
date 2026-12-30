# email/header_colon_off@0.0.0

Validate an RFC 5322 §3.6.8 header field name (`1+` `ftext` bytes `0x21..0x39` or `0x3b..0x7e`) at the start of `[line, line + len)` and return the 0-based byte offset of the terminating `':'` (`0x3a`), or `-1` if missing or malformed.

Pure, bounded loop (`<= len` iterations), zero stack bytes, verified and formally proved on `x86_64`, `arm64`, and `wasm32`.
