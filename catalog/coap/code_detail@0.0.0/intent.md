# coap/code_detail@0.0.0

## x86_64

Extract the 5-bit RFC 7252 §12.1 CoAP code detail (`code & 0x1f`, `0..31`) from an 8-bit CoAP code byte (`c.dd`).

- ABI: `rdi = code` (`0..255`) -> `rax = detail` (`0..31`).

## arm64

Extract the 5-bit RFC 7252 §12.1 CoAP code detail (`code & 0x1f`, `0..31`).

- ABI: `x0 = code` (`0..255`) -> `x0 = detail` (`0..31`).

## wasm32

Extract the 5-bit CoAP code detail (`code & 0x1f`, `0..31`).
