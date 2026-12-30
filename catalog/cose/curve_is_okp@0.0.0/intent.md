# cose/curve_is_okp@0.0.0

## x86_64

Return `1` if `crv` is an RFC 9053 OKP curve (`4`=X25519, `5`=X448, `6`=Ed25519, `7`=Ed448), else `0`.

- ABI: `rdi = crv` (`0..255`) -> `rax = result` (`0 | 1`).

## arm64

- ABI: `x0 = crv` -> `x0 = result`.

## wasm32

- ABI: `(crv: i32) -> result: i32`.
