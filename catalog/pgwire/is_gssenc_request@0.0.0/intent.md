# pgwire/is_gssenc_request@0.0.0

## x86_64

Return `1` if `[buf, buf + len)` is at least 8 bytes and starts with a PostgreSQL §55.7 GSSENCRequest packet (`00 00 00 08 04 d2 16 30`, length 8 + code `80877104`), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = matched` (`0 | 1`).

## arm64

Detect PostgreSQL §55.7 GSSENCRequest packet (`00 00 00 08 04 d2 16 30`).

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = matched` (`0 | 1`).

## wasm32

Detect PostgreSQL §55.7 GSSENCRequest packet (`00 00 00 08 04 d2 16 30`).
