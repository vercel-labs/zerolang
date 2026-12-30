# ws/frame_hdr_valid@0.0.0

## x86_64

Validate an RFC 6455 §5.2/§5.5 unextended WebSocket frame header in `[buf, buf + len)`:
- `len >= 2`
- `RSV1..RSV3 == 0` (`(buf[0] & 0x70) == 0`)
- Defined opcode (`0, 1, 2, 8, 9, 10`)
- Control frames (`op >= 8`) must have `FIN == 1` and `len7 <= 125`
- `len >= header_len` (`2..14`), and if `len7 == 127` then `buf[2] < 0x80` (MSB clear)

Returns `1` if valid, else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).

## arm64

Validate an RFC 6455 §5.2/§5.5 unextended WebSocket frame header -> `0 | 1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).

## wasm32

Validate an RFC 6455 §5.2/§5.5 unextended WebSocket frame header -> `0 | 1`.
