# resp/is_null_bulk@0.0.0

## x86_64

Return `1` if `[buf, buf + len)` starts with the RESP2 null bulk string `"$-1\r\n"`, else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = is_null` (`0 | 1`).
- Edge cases: `"$-1\r\n"` -> `1`; `"$-1\r\n+OK"` -> `1`; `"$-1\r"` (4 bytes) -> `0`; `"$0\r\n\r\n"` -> `0`; `"*-1\r\n"` -> `0`.

## arm64

Return `1` if `[buf, buf + len)` starts with the RESP2 null bulk string `"$-1\r\n"`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = is_null` (`0 | 1`).
- Edge cases: `"$-1\r\n"` -> `1`; `"$-1\r\n+OK"` -> `1`; `"$-1\r"` (4 bytes) -> `0`; `"$0\r\n\r\n"` -> `0`; `"*-1\r\n"` -> `0`.
