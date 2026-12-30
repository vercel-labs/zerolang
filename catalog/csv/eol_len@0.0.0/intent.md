# csv/eol_len@0.0.0

## x86_64

Return the RFC 4180 record line-ending byte length at `buf[0]` in `[buf, buf + len)`: `2` for `"\r\n"`, `1` for `"\n"` or `"\r"`, else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = eol_len` (`0 | 1 | 2`).

## arm64

Return `2` for `"\r\n"`, `1` for `"\n"` or `"\r"`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = eol_len` (`0 | 1 | 2`).

## wasm32

Return `2` for `"\r\n"`, `1` for `"\n"` or `"\r"`, else `0`.
