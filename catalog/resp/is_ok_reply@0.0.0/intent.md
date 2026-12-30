# resp/is_ok_reply@0.0.0

## x86_64

Return `1` if `[buf, buf + len)` starts with the 5-byte Redis RESP simple-string OK reply `"+OK\r\n"`, else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = is_ok` (`0 | 1`).

## arm64

Return `1` if `[buf, buf + len)` starts with `"+OK\r\n"`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = is_ok` (`0 | 1`).

## wasm32

Return `1` if `[buf, buf + len)` starts with `"+OK\r\n"`, else `0`.
