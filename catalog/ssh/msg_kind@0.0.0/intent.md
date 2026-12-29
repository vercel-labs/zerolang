# ssh/msg_kind@0.0.0

## x86_64

Classify an RFC 4250 §4.1.2 SSH message number (`0..255`): `1`=transport generic (`1..19`), `2`=algorithm negotiation (`20..29`), `3`=KEX method-specific (`30..49`), `4`=userauth generic (`50..59`), `5`=userauth method-specific (`60..79`), `6`=connection protocol (`80..127`), else `0`.

- ABI: `rdi = m` (`0..255`) -> `rax = kind` (`0..6`).
- Edge cases: `0`->`0`; `1`/`19`->`1`; `20` (KEXINIT)->`2`; `30`->`3`; `50`->`4`; `60`->`5`; `80`/`127`->`6`; `128`/`255`->`0`.

## arm64

Classify an RFC 4250 §4.1.2 SSH message number (`0..255`): `1`=transport generic (`1..19`), `2`=algorithm negotiation (`20..29`), `3`=KEX method-specific (`30..49`), `4`=userauth generic (`50..59`), `5`=userauth method-specific (`60..79`), `6`=connection protocol (`80..127`), else `0`.

- ABI: `x0 = m` (`0..255`) -> `x0 = kind` (`0..6`).
- Edge cases: `0`->`0`; `1`/`19`->`1`; `20` (KEXINIT)->`2`; `30`->`3`; `50`->`4`; `60`->`5`; `80`/`127`->`6`; `128`/`255`->`0`.
