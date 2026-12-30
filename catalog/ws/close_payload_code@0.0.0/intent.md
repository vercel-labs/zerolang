# ws/close_payload_code@0.0.0

## x86_64

Validate an unmasked RFC 6455 §5.5.1 WebSocket Close control frame payload `[buf, buf + len)`:
- If `len == 0`: return `0` (empty Close payload, valid)
- If `len == 1` or `len > 125`: return `-1`
- If `2 <= len <= 125`: read big-endian 16-bit status code at `buf[0..2)`; if it is a valid on-wire RFC 6455 §7.4 close code (`1000..1003`, `1007..1014`, or `3000..4999`), return that code, else return `-1`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = code` (`-1 | 0..4999`).

## arm64

Validate a Close frame payload and return `0` (empty), valid close code (`1000..4999`), or `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = code` (`-1 | 0..4999`).

## wasm32

Validate a Close frame payload and return `0`, valid close code (`1000..4999`), or `-1`.
