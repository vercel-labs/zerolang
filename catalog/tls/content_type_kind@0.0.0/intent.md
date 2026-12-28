# tls/content_type_kind@0.0.0

Classify a TLS record `ContentType` byte (`0..255`): `1`=ChangeCipherSpec (`20`), `2`=Alert (`21`), `3`=Handshake (`22`), `4`=ApplicationData (`23`), `5`=Heartbeat (`24`), else `0`.

- ABI: `rdi = ct` (`0..255`) -> `rax = kind` (`0..5`).
- Edge cases: `19`->`0`; `20..24`->`1..5`; `25`, `255`->`0`.
