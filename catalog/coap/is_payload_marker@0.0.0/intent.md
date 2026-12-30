# coap/is_payload_marker@0.0.0

## x86_64

Return `1` if `b` (`0..255`) is the RFC 7252 §3 CoAP Payload Marker byte (`0xff`), else `0`.

- ABI: `rdi = b` (`0..255`) -> `rax = ok` (`0 | 1`).

## arm64

Return `1` if `b` (`0..255`) is `0xff`, else `0`.

- ABI: `x0 = b` (`0..255`) -> `x0 = ok` (`0 | 1`).

## wasm32

Return `1` if `b == 0xff`, else `0`.
