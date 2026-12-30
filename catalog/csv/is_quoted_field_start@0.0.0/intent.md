# csv/is_quoted_field_start@0.0.0

## x86_64

Return `1` if `len >= 1` and `buf[0] == '"'` (`0x22`), indicating an RFC 4180 escaped/quoted field start, else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = is_quoted` (`0 | 1`).

## arm64

Return `1` iff `len >= 1` and `buf[0] == '"'`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = is_quoted` (`0 | 1`).

## wasm32

Return `1` iff `len >= 1` and `buf[0] == '"'`, else `0`.
