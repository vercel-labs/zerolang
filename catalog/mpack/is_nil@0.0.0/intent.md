# mpack/is_nil@0.0.0

## x86_64

Return `1` if MessagePack format byte `b` (`0..255`) is `nil` (`0xc0`), else `0`.

- ABI: `rdi = b` (`0..255`) -> `rax = valid` (`0 | 1`).

## arm64

- ABI: `x0 = b` -> `x0 = valid`.

## wasm32

- ABI: `(b: i32) -> valid: i32`.
