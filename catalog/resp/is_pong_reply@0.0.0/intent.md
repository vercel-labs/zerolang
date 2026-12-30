# resp/is_pong_reply@0.0.0

## x86_64

Return `1` if `[buf, buf + len)` starts with the 7-byte Redis RESP simple-string PONG reply `"+PONG\r\n"`, else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = is_pong` (`0 | 1`).

## arm64

Return `1` if `[buf, buf + len)` starts with `"+PONG\r\n"`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = is_pong` (`0 | 1`).

## wasm32

Return `1` if `[buf, buf + len)` starts with `"+PONG\r\n"`, else `0`.
