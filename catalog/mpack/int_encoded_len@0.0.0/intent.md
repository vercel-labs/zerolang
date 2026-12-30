# mpack/int_encoded_len@0.0.0

## x86_64

Return minimal MessagePack encoded length (`1`, `2`, `3`, `5`, or `9`) for signed 64-bit integer `val` (two's complement in `u64` register): `-32..127`->`1`, `-128..255`->`2`, `-32768..65535`->`3`, `-2147483648..4294967295`->`5`, else `9`.

- ABI: `rdi = val` (`u64`) -> `rax = elen` (`1..9`).

## arm64

- ABI: `x0 = val` -> `x0 = elen`.

## wasm32

- ABI: `(val: i64) -> elen: i32`.
