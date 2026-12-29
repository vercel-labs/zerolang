# coap/is_request_code@0.0.0

## x86_64

Return `1` if `code` (`0..255`) is a defined RFC 7252 / RFC 8132 CoAP request method code (`1`=GET, `2`=POST, `3`=PUT, `4`=DELETE, `5`=FETCH, `6`=PATCH, `7`=iPATCH), else `0`.

- ABI: `rdi = code` (`0..255`) -> `rax = is_req` (`0 | 1`).
- Edge cases: `0` (Empty)->`0`; `1..7`->`1`; `8`, `0x45` (2.05 Content)->`0`.

## arm64

Return `1` if `code` (`0..255`) is a defined RFC 7252 / RFC 8132 CoAP request method code (`1`=GET, `2`=POST, `3`=PUT, `4`=DELETE, `5`=FETCH, `6`=PATCH, `7`=iPATCH), else `0`.

- ABI: `x0 = code` (`0..255`) -> `x0 = is_req` (`0 | 1`).
- Edge cases: `0` (Empty)->`0`; `1..7`->`1`; `8`, `0x45` (2.05 Content)->`0`.
