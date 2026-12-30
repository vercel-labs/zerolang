# mime/header_colon_off@0.0.0

Scan an RFC 5322 §2.2 header line `[buf, buf + len)` for a valid non-empty field name (`1*ftext`, printable US-ASCII `0x21..0x7E` excluding `':'`) terminated by `':'` (`0x3A`).

- Returns the 0-based byte offset of `':'` (`1..len-1`), or `-1` if empty, starts with `':'`, contains a non-`ftext` byte before `':'`, or lacks `':'`.
- Pure, bounded loop (`<= len` iterations), zero stack bytes, verified and formally proved on `x86_64`, `arm64`, and `wasm32`.
