# cose/curve_valid@0.0.0

Validate RFC 9053 COSE Elliptic Curve identifier.

Returns `1` iff IANA COSE curve ID `crv` is in `1..7` (`1`=P-256, `2`=P-384, `3`=P-521, `4`=X25519, `5`=X448, `6`=Ed25519, `7`=Ed448), else `0`.

## wasm32

Return `1` if `crv` in `1..7`, else `0`.

- ABI: `(crv: i32) -> result: i32`.
