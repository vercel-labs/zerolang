# cose-arm64/kty_valid@0.0.0

Validate RFC 9053 COSE Key Type identifier.

Returns `1` iff IANA COSE key type `kty` is in `1..5` (`1`=OKP, `2`=EC2, `3`=RSA, `4`=Symmetric, `5`=HSS-LMS), else `0`.
