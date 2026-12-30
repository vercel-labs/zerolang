# pem/is_b64_pad_char@0.0.0

## x86_64

Return `1` if `ch` (`0..255`) is the RFC 4648 / RFC 7468 Base64 padding byte `'='` (`0x3d`), else `0`.

- ABI: `rdi = ch` (`0..255`) -> `rax = is_pad` (`0 | 1`).

## arm64

Return `1` iff `ch == '='` (`0x3d`), else `0`.

- ABI: `x0 = ch` (`0..255`) -> `x0 = is_pad` (`0 | 1`).

## wasm32

Return `1` iff `ch == '='` (`0x3d`), else `0`.
