# coap/tkl_of@0.0.0

## x86_64

Extract and validate the 4-bit RFC 7252 §3 CoAP Token Length (`b0 & 0x0f`, `0..8`), returning `-1` for reserved lengths `9..15`.

- ABI: `rdi = b0` (`0..255`) -> `rax = tkl` (`-1` or `0..8`).
- Edge cases: `0x40`->`0`; `0x48`->`8`; `0x49`->`-1`; `0x4f`->`-1`.

## arm64

Extract and validate the 4-bit RFC 7252 §3 CoAP Token Length (`b0 & 0x0f`, `0..8`), returning `-1` for reserved lengths `9..15`.

- ABI: `x0 = b0` (`0..255`) -> `x0 = tkl` (`-1` or `0..8`).
- Edge cases: `0x40`->`0`; `0x48`->`8`; `0x49`->`-1`; `0x4f`->`-1`.
