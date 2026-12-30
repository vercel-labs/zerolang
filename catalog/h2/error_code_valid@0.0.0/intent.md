# h2/error_code_valid@0.0.0

## x86_64

Return `1` if `code` (`0..4294967295`) is a standard RFC 9113 §7 HTTP/2 error code (`0x0` `NO_ERROR` through `0xd` `HTTP_1_1_REQUIRED`), else `0`.

- ABI: `rdi = code` (`0..4294967295`) -> `rax = valid` (`0 | 1`).

## arm64

Return `1` if `code` (`0..4294967295`) is a standard RFC 9113 §7 HTTP/2 error code (`0x0..0xd`), else `0`.

- ABI: `x0 = code` (`0..4294967295`) -> `x0 = valid` (`0 | 1`).

## wasm32

Return `1` if `code` (`i32`, unsigned) is `<= 13` (`0x0..0xd`), else `0`.
