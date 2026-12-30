# csv/is_escaped_quote_at@0.0.0

## x86_64

Return `1` if `len >= 2` and `[buf, buf + 2)` is an RFC 4180 §2.7 doubled-quote escape `""` (`0x22 0x22`), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = is_esc` (`0 | 1`).

## arm64

Return `1` iff `len >= 2` and `buf[0..2] == "\"\""`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = is_esc` (`0 | 1`).

## wasm32

Return `1` iff `len >= 2` and `buf[0..2] == "\"\""`, else `0`.
