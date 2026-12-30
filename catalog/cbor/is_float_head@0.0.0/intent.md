# cbor/is_float_head@0.0.0

## x86_64

Return IEEE-754 float payload width (`2` for `0xf9` binary16, `4` for `0xfa` binary32, `8` for `0xfb` binary64), else `0`.

- ABI: `rdi = ib` (`0..255`) -> `rax = width` (`0..8`).

## arm64

- ABI: `x0 = ib` -> `x0 = width`.

## wasm32

- ABI: `(ib: i32) -> width: i32`.
