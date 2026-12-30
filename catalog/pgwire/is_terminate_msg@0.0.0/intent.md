# pgwire/is_terminate_msg@0.0.0

## x86_64

Return `1` if `[buf, buf + len)` starts with the 5-byte PostgreSQL §55.7 Terminate message (`'X'` + `00 00 00 04`), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = matched` (`0 | 1`).

## arm64

Detect PostgreSQL §55.7 Terminate message (`58 00 00 00 04`).

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = matched` (`0 | 1`).

## wasm32

Detect PostgreSQL §55.7 Terminate message (`58 00 00 00 04`).
