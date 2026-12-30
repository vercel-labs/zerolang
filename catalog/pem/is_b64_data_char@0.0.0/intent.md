# pem/is_b64_data_char@0.0.0

## x86_64

Return `1` if `ch` (`0..255`) is a standard RFC 4648 §4 / RFC 7468 Base64 data alphabet character (`[A-Za-z0-9+/]`, excluding `'='` padding and whitespace), else `0`.

- ABI: `rdi = ch` (`0..255`) -> `rax = valid` (`0 | 1`).

## arm64

Return `1` iff `ch` is in `[A-Za-z0-9+/]`, else `0`.

- ABI: `x0 = ch` (`0..255`) -> `x0 = valid` (`0 | 1`).

## wasm32

Return `1` iff `ch` is in `[A-Za-z0-9+/]`, else `0`.
