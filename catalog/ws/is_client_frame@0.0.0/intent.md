# ws/is_client_frame@0.0.0

## x86_64

Return `1` if `[buf, buf + len)` begins with a complete masked RFC 6455 §5.1 client-to-server WebSocket frame header (`len >= 6`, `MASK` bit set in `buf[1]`, and `len >= header_len`), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = is_client` (`0 | 1`).

## arm64

Return `1` iff `[buf, buf + len)` begins with a complete masked client WebSocket frame header, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = is_client` (`0 | 1`).

## wasm32

Return `1` iff `[buf, buf + len)` begins with a complete masked client WebSocket frame header, else `0`.
