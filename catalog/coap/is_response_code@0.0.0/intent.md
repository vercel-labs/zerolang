# coap/is_response_code@0.0.0

## x86_64

Return `1` if `code` (`0..255`) is an RFC 7252 §12.1.2 CoAP response code (class `2` Success, `4` Client Error, or `5` Server Error), else `0`.

- ABI: `rdi = code` (`0..255`) -> `rax = ok` (`0 | 1`).

## arm64

Return `1` if `code` (`0..255`) has CoAP response class `2`, `4`, or `5`, else `0`.

- ABI: `x0 = code` (`0..255`) -> `x0 = ok` (`0 | 1`).

## wasm32

Return `1` if `((code >>u 5) & 7)` is `2`, `4`, or `5`, else `0`.
