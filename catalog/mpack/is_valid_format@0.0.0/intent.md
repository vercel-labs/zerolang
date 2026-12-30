# mpack/is_valid_format@0.0.0

## x86_64

Return `1` if `b` (`0..255`) is a valid MessagePack format byte (everything except reserved `0xc1` never-used), else `0`.

- ABI: `rdi = b` (`0..255`) -> `rax = valid` (`0 | 1`).

## arm64

- ABI: `x0 = b` -> `x0 = valid`.

## wasm32

- ABI: `(b: i32) -> valid: i32`.
