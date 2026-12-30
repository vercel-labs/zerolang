# bson/elem_is_container@0.0.0

## x86_64

Return `1` if `t` is a BSON container element type (`0x03` embedded document or `0x04` array), else `0`.

- ABI: `rdi = t` (`0..255`) -> `rax = result` (`0 | 1`).

## arm64

- ABI: `x0 = t` -> `x0 = result`.

## wasm32

- ABI: `(t: i32) -> result: i32`.
