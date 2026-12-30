# resp/is_error_prefix@0.0.0

## x86_64

Return `1` if byte `b` (`0..255`) is a Redis RESP error frame prefix (`'-'` Simple Error or `'!'` RESP3 Blob Error), else `0`.

- ABI: `rdi = b` (`0..255`) -> `rax = is_err` (`0 | 1`).

## arm64

Return `1` if `b` is `'-'` (`0x2d`) or `'!'` (`0x21`), else `0`.

- ABI: `x0 = b` (`0..255`) -> `x0 = is_err` (`0 | 1`).

## wasm32

Return `1` if `b` is `'-'` or `'!'`, else `0`.
