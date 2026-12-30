# cose/kty_valid@0.0.0

Validate RFC 9053 COSE Key Type identifier.

Returns `1` iff IANA COSE key type `kty` is in `1..5` (`1`=OKP, `2`=EC2, `3`=RSA, `4`=Symmetric, `5`=HSS-LMS), else `0`.

## wasm32

Return `1` if `kty` in `1..5`, else `0`.

- ABI: `(kty: i32) -> result: i32`.
