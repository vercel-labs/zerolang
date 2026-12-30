# cose/curve_coord_bytes@0.0.0

## x86_64

Return RFC 9053 §7.1 COSE curve coordinate byte width (`1/4/6`->`32`, `2`->`48`, `3`->`66`, `5`->`56`, `7`->`57`), or `0` for unknown curves.

- ABI: `rdi = crv` (`0..255`) -> `rax = bytes` (`0..66`).

## arm64

- ABI: `x0 = crv` -> `x0 = bytes`.

## wasm32

- ABI: `(crv: i32) -> bytes: i32`.
