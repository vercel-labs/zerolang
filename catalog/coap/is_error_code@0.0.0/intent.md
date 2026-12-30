# coap/is_error_code@0.0.0

## x86_64

Return `1` if `code` is an RFC 7252 CoAP error response (`4.xx` client error or `5.xx` server error), else `0`.

- ABI: `rdi = code` (`0..255`) -> `rax = is_err` (`0 | 1`).

## arm64

- ABI: `x0 = code` -> `x0 = is_err`.

## wasm32

- ABI: `(code: i32) -> is_err: i32`.
