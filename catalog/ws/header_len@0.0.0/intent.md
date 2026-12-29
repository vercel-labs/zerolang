# ws/header_len@0.0.0

## x86_64

Compute the RFC 6455 §5.2 WebSocket framing header byte length (`2` + `{0, 2, 8}` extended length + `{0, 4}` masking key = `2, 4, 6, 8, 10, or 14`) from `buf[1]` in `[buf, buf + len)`, returning `0` if `len < header_len` (framing size only; does not validate opcode/RSV semantics).

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = hlen` (`0` or `2..14`).
- Edge cases: unmasked small -> `2`; masked small -> `6`; unmasked 16-bit (`0x7e`) -> `4`; masked 16-bit (`0xfe`) -> `8`; unmasked 64-bit (`0x7f`) -> `10`; masked 64-bit (`0xff`) -> `14`; truncated buffer -> `0`.

## arm64

Compute the RFC 6455 §5.2 WebSocket framing header byte length (`2` + `{0, 2, 8}` extended length + `{0, 4}` masking key = `2, 4, 6, 8, 10, or 14`) from `buf[1]` in `[buf, buf + len)`, returning `0` if `len < header_len` (framing size only; does not validate opcode/RSV semantics).

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = hlen` (`0` or `2..14`).
- Edge cases: unmasked small -> `2`; masked small -> `6`; unmasked 16-bit (`0x7e`) -> `4`; masked 16-bit (`0xfe`) -> `8`; unmasked 64-bit (`0x7f`) -> `10`; masked 64-bit (`0xff`) -> `14`; truncated buffer -> `0`.
