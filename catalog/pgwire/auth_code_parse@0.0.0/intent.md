# pgwire/auth_code_parse@0.0.0

## x86_64

Validate a PostgreSQL §55.7 `Authentication` (`'R'`) message header at `[buf, buf + len)` (`len >= 9`, `buf[0] == 'R'`, big-endian `msg_len >= 8`) and return the big-endian 32-bit auth code at `buf[5..9)` (`0..4294967295`), or `-1` if short/malformed.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = code` (`-1` or `0..4294967295`).

## arm64

Validate `'R'` Authentication header and decode big-endian u32 auth code at `buf[5..9)`, or `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = code` (`-1` or `0..4294967295`).

## wasm32

Validate `'R'` Authentication header and decode big-endian u32 auth code at `buf[5..9)` as `i64` (`0..4294967295`), or `-1`.
