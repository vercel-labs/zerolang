# tls/version_kind@0.0.0

## x86_64

Classify a 16-bit TLS `ProtocolVersion` (`0..65535`): `1`=SSL 3.0 (`0x0300`), `2`=TLS 1.0 (`0x0301`), `3`=TLS 1.1 (`0x0302`), `4`=TLS 1.2 (`0x0303`), `5`=TLS 1.3 (`0x0304`), else `0`.

- ABI: `rdi = ver` (`u16`) -> `rax = kind` (`0..5`).
- Edge cases: `0x02ff`->`0`; `0x0300..0x0304`->`1..5`; `0x0305`, `0xfeff` (DTLS)->`0`.

## arm64

Classify a 16-bit TLS `ProtocolVersion` (`0..65535`): `1`=SSL 3.0 (`0x0300`), `2`=TLS 1.0 (`0x0301`), `3`=TLS 1.1 (`0x0302`), `4`=TLS 1.2 (`0x0303`), `5`=TLS 1.3 (`0x0304`), else `0`.

- ABI: `x0 = ver` (`u16`) -> `x0 = kind` (`0..5`).
- Edge cases: `0x02ff`->`0`; `0x0300..0x0304`->`1..5`; `0x0305`, `0xfeff` (DTLS)->`0`.
