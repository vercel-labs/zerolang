# coap/code_of@0.0.0

## x86_64

Extract the 8-bit RFC 7252 §3 CoAP Code byte at `buf[1]` when `len >= 4`, else `-1`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = code` (`-1 | 0..255`).

## arm64

Extract the 8-bit RFC 7252 §3 CoAP Code byte at `buf[1]` when `len >= 4`, else `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = code` (`-1 | 0..255`).

## wasm32

Extract the 8-bit CoAP Code byte at `buf[1]` when `len >= 4` and within 64 KiB linear memory, else `-1`.
