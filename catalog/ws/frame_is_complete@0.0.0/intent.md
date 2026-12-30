# ws/frame_is_complete@0.0.0

## x86_64

Return `1` if `[buf, buf + len)` contains a complete RFC 6455 §5.2 WebSocket frame (full header including optional 4-byte masking key plus full declared payload bytes, with 64-bit length high 32 bits clear and `payload_len <= 0x7ffffff0`), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = complete` (`0 | 1`).

## arm64

Return `1` iff `[buf, buf + len)` contains a complete RFC 6455 §5.2 WebSocket frame, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = complete` (`0 | 1`).

## wasm32

Return `1` iff `[buf, buf + len)` contains a complete RFC 6455 §5.2 WebSocket frame, else `0`.
