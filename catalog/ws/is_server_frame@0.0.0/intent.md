# ws/is_server_frame@0.0.0

## x86_64

Return `1` if `[buf, buf + len)` begins with a complete unmasked RFC 6455 §5.1 server-to-client WebSocket frame header (`len >= 2`, `MASK` bit clear in `buf[1]`, and `len >= header_len`), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = is_server` (`0 | 1`).

## arm64

Return `1` iff `[buf, buf + len)` begins with a complete unmasked server WebSocket frame header, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = is_server` (`0 | 1`).

## wasm32

Return `1` iff `[buf, buf + len)` begins with a complete unmasked server WebSocket frame header, else `0`.
