# pem/is_pem_ws@0.0.0

## x86_64

Return `1` if `ch` (`0..255`) is an RFC 7468 PEM whitespace byte (`SP` `0x20`, `HT` `0x09`, `LF` `0x0a`, or `CR` `0x0d`), else `0`.

- ABI: `rdi = ch` (`0..255`) -> `rax = is_ws` (`0 | 1`).

## arm64

Return `1` iff `ch` is `SP`, `HT`, `LF`, or `CR`, else `0`.

- ABI: `x0 = ch` (`0..255`) -> `x0 = is_ws` (`0 | 1`).

## wasm32

Return `1` iff `ch` is `SP`, `HT`, `LF`, or `CR`, else `0`.
