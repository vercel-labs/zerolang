# pem/is_begin_line@0.0.0

## x86_64

Return `1` if `len >= 11` and `[buf, buf + 11)` matches the RFC 7468 §2 pre-encapsulation prefix `"-----BEGIN "`, else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: `"-----BEGIN"` (10 bytes, no space)->`0`; `"-----BEGIN CERTIFICATE-----"`->`1`; `"-----END "`->`0`.

## arm64

Return `1` if `len >= 11` and `[buf, buf + 11)` matches the RFC 7468 §2 pre-encapsulation prefix `"-----BEGIN "`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: `"-----BEGIN"` (10 bytes, no space)->`0`; `"-----BEGIN CERTIFICATE-----"`->`1`; `"-----END "`->`0`.
