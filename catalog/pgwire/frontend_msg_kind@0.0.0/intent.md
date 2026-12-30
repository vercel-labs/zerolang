# pgwire/frontend_msg_kind@0.0.0

## x86_64

Classify a PostgreSQL §55.7 frontend wire message type byte `tag` (`0..255`):
- `1`: Simple Query (`'Q'`)
- `2`: Extended Query (`'P'` Parse, `'B'` Bind, `'E'` Execute, `'D'` Describe, `'C'` Close)
- `3`: Sync / Flush (`'S'`, `'H'`)
- `4`: Password / SASL (`'p'`)
- `5`: Copy (`'d'` CopyData, `'c'` CopyDone, `'f'` CopyFail)
- `6`: Terminate (`'X'`)
- `0`: Other / unknown

- ABI: `rdi = tag` (`0..255`) -> `rax = kind` (`0..6`).

## arm64

Classify PostgreSQL §55.7 frontend message tag byte (`0..255`) -> `0..6`.

- ABI: `x0 = tag` (`0..255`) -> `x0 = kind` (`0..6`).

## wasm32

Classify PostgreSQL §55.7 frontend message tag byte -> `0..6`.
