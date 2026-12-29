# coap/type_of@0.0.0

## x86_64

Extract the 2-bit RFC 7252 CoAP message type (`(b0 >> 4) & 3`: `0`=CON, `1`=NON, `2`=ACK, `3`=RST) from header byte 0.

- ABI: `rdi = b0` (`0..255`) -> `rax = mtype` (`0..3`).
- Edge cases: `0x40` (CON)->`0`; `0x54` (NON)->`1`; `0x60` (ACK)->`2`; `0x70` (RST)->`3`.

## arm64

Extract the 2-bit RFC 7252 CoAP message type (`(b0 >> 4) & 3`: `0`=CON, `1`=NON, `2`=ACK, `3`=RST) from header byte 0.

- ABI: `x0 = b0` (`0..255`) -> `x0 = mtype` (`0..3`).
- Edge cases: `0x40` (CON)->`0`; `0x54` (NON)->`1`; `0x60` (ACK)->`2`; `0x70` (RST)->`3`.
