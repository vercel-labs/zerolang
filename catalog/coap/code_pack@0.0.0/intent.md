# coap/code_pack@0.0.0

## x86_64

Pack a 3-bit RFC 7252 §12.1 CoAP class (`cls`, `0..7`) and 5-bit detail (`detail`, `0..31`) into an 8-bit CoAP code byte `((cls & 7) << 5) | (detail & 31)` (`0..255`).

- ABI: `rdi = cls` (`0..7`), `rsi = detail` (`0..31`) -> `rax = code` (`0..255`).

## arm64

Pack a 3-bit CoAP class and 5-bit detail into an 8-bit CoAP code byte `0..255`.

- ABI: `x0 = cls` (`0..7`), `x1 = detail` (`0..31`) -> `x0 = code` (`0..255`).

## wasm32

Pack `((cls & 7) << 5) | (detail & 31)` into `i32` (`0..255`).
