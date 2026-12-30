# mpack/uint_encoded_len@0.0.0

## x86_64

Return minimal MessagePack encoded length (`1`, `2`, `3`, `5`, or `9`) for unsigned 64-bit integer `val`.

- ABI: `rdi = val` (`u64`) -> `rax = elen` (`1..9`).

## arm64

- ABI: `x0 = val` -> `x0 = elen`.

## wasm32

- ABI: `(val: i64) -> elen: i32`.
