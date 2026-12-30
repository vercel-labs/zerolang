# resp/is_empty_bulk@0.0.0

## x86_64

Return `1` if `[buf, buf + len)` starts with the 6-byte Redis RESP empty bulk string `"$0\r\n\r\n"`, else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = is_empty` (`0 | 1`).

## arm64

Return `1` if `[buf, buf + len)` starts with `"$0\r\n\r\n"`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = is_empty` (`0 | 1`).

## wasm32

Return `1` if `[buf, buf + len)` starts with `"$0\r\n\r\n"`, else `0`.
