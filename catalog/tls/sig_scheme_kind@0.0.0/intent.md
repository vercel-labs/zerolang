# tls/sig_scheme_kind@0.0.0

Classify an RFC 8446 TLS 1.3 `SignatureScheme` (`0..65535`):
- `1` = ECDSA (`0x0403` secp256r1/SHA256, `0x0503` secp384r1/SHA384, `0x0603` secp521r1/SHA512)
- `2` = RSA-PSS-RSAE (`0x0804`, `0x0805`, `0x0806`)
- `3` = RSA-PSS-PSS (`0x0809`, `0x080a`, `0x080b`)
- `4` = EdDSA (`0x0807` Ed25519, `0x0808` Ed448)
- `5` = RSA-PKCS1 (`0x0401`, `0x0501`, `0x0601`)
- `0` = other / unsupported

Pure leaf, 0 stack bytes.
