# bson/elem_is_deprecated@0.0.0

## x86_64

Return `1` if `t` is a deprecated BSON v1.1 element type (`0x06` Undefined, `0x0c` DBPointer, `0x0e` Symbol, `0x0f` CodeWithScope), else `0`.

- ABI: `rdi = t` (`0..255`) -> `rax = result` (`0 | 1`).

## arm64

- ABI: `x0 = t` -> `x0 = result`.

## wasm32

- ABI: `(t: i32) -> result: i32`.
