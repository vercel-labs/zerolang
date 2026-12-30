# tls/named_group_kind@0.0.0

Classify an RFC 8446 / IANA TLS `NamedGroup` (`0..65535`):
- `1` = `secp256r1` (`23`)
- `2` = `secp384r1` (`24`)
- `3` = `secp521r1` (`25`)
- `4` = `x25519` (`29`)
- `5` = `x448` (`30`)
- `6` = `ffdhe2048..ffdhe8192` (`256..260`)
- `7` = `X25519MLKEM768` (`0x11ec`)
- `0` = other / unsupported

Pure leaf, 0 stack bytes.
