# bson/bin_subtype_is_uuid@0.0.0

## x86_64

Return `1` if `s` is a BSON binary UUID subtype (`0x03` legacy or `0x04` standard RFC 4122), else `0`.

- ABI: `rdi = s` (`0..255`) -> `rax = result` (`0 | 1`).

## arm64

- ABI: `x0 = s` -> `x0 = result`.

## wasm32

- ABI: `(s: i32) -> result: i32`.
