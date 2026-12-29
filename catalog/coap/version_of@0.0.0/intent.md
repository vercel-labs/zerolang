# coap/version_of@0.0.0

## x86_64

Extract the 2-bit RFC 7252 CoAP version field (`b0 >> 6`, `0..3`) from header byte 0.

- ABI: `rdi = b0` (`0..255`) -> `rax = ver` (`0..3`).
- Edge cases: `0x00`->`0`; `0x40` (v1 CON)->`1`; `0x80`->`2`; `0xff`->`3`.

## arm64

Extract the 2-bit RFC 7252 CoAP version field (`b0 >> 6`, `0..3`) from header byte 0.

- ABI: `x0 = b0` (`0..255`) -> `x0 = ver` (`0..3`).
- Edge cases: `0x00`->`0`; `0x40` (v1 CON)->`1`; `0x80`->`2`; `0xff`->`3`.
