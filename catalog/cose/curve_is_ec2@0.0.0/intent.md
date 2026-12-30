# cose/curve_is_ec2@0.0.0

## x86_64

Return `1` if `crv` is an RFC 9053 EC2 NIST curve (`1`=P-256, `2`=P-384, `3`=P-521), else `0`.

- ABI: `rdi = crv` (`0..255`) -> `rax = result` (`0 | 1`).

## arm64

- ABI: `x0 = crv` -> `x0 = result`.

## wasm32

- ABI: `(crv: i32) -> result: i32`.
