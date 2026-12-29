# pem/is_end_line@0.0.0

## x86_64

Return `1` if `len >= 9` and `[buf, buf + 9)` matches the RFC 7468 §2 post-encapsulation prefix `"-----END "`, else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: `"-----END"` (8 bytes)->`0`; `"-----END PRIVATE KEY-----"`->`1`; `"-----BEGIN "`->`0`.

## arm64

Return `1` if `len >= 9` and `[buf, buf + 9)` matches the RFC 7468 §2 post-encapsulation prefix `"-----END "`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: `"-----END"` (8 bytes)->`0`; `"-----END PRIVATE KEY-----"`->`1`; `"-----BEGIN "`->`0`.
