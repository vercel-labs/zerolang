# ws/payload_len_u64@0.0.0

## x86_64

Parse the RFC 6455 §5.2 WebSocket payload byte length from `[buf, buf + len)`:
- `len7 = buf[1] & 0x7f`
- If `len7 <= 125` and `len >= 2`: return `len7`
- If `len7 == 126` and `len >= 4`: return big-endian `u16` at `buf[2..4)`
- If `len7 == 127`, `len >= 10`, and `buf[2] < 0x80` (63-bit non-negative per RFC 6455): return big-endian `u64` at `buf[2..10)`
- Otherwise (truncated header or reserved MSB set on 64-bit length): return `0` (pair with `ws/header_len` to validate header completeness).

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = plen` (`0..profile.max_u64`).

## arm64

Parse the RFC 6455 §5.2 WebSocket payload length -> `0..profile.max_u64`, or `0` on truncated/invalid header.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = plen` (`0..profile.max_u64`).

## wasm32

Parse the RFC 6455 §5.2 WebSocket payload length (`i64`) -> `0..2^63-1`, or `0` on truncated/invalid header.
