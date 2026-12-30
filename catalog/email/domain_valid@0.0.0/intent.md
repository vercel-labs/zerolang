# email/domain_valid@0.0.0

Return `1` if `[dom, dom + len)` is a valid RFC 5321 §4.1.2 / RFC 1035 LDH email domain (`1 <= len <= 253`, dot-separated labels of `1..63` bytes each, no leading/trailing `'.'` or `'-'`, no empty labels, interior bytes `[A-Za-z0-9-]`), else `0`.

Pure, bounded loop (`<= 253` iterations), zero stack bytes, verified and formally proved on `x86_64`, `arm64`, and `wasm32`.
