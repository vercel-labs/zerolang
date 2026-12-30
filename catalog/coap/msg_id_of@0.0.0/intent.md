# coap/msg_id_of@0.0.0

## x86_64

Extract the big-endian 16-bit RFC 7252 §3 CoAP Message ID at `buf[2..4)` when `len >= 4`, else `-1`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = mid` (`-1 | 0..65535`).

## arm64

Extract the big-endian 16-bit RFC 7252 §3 CoAP Message ID at `buf[2..4)` when `len >= 4`, else `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = mid` (`-1 | 0..65535`).

## wasm32

Extract the big-endian 16-bit CoAP Message ID at `buf[2..4)` when `len >= 4` and within 64 KiB linear memory, else `-1`.
