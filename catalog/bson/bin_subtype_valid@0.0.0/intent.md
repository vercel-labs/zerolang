# bson/bin_subtype_valid@0.0.0

## x86_64

Return `1` if `s` is a valid BSON binary subtype (`0x00..0x09` standard or `0x80..0xff` user-defined), else `0`.

- ABI: `rdi = s` (`0..255`) -> `rax = result` (`0 | 1`).

## arm64

- ABI: `x0 = s` -> `x0 = result`.

## wasm32

- ABI: `(s: i32) -> result: i32`.
