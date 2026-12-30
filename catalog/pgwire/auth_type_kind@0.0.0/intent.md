# pgwire/auth_type_kind@0.0.0

## x86_64

Classify a PostgreSQL §55.7 `Authentication` (`'R'`) 32-bit auth type code (`0..4294967295`):
- `1`: `AuthenticationOk` (`0`)
- `2`: `AuthenticationCleartextPassword` (`3`)
- `3`: `AuthenticationMD5Password` (`5`)
- `4`: `AuthenticationSASL` (`10`)
- `5`: `AuthenticationSASLContinue` (`11`)
- `6`: `AuthenticationSASLFinal` (`12`)
- `0`: Other / unsupported

- ABI: `rdi = code` (`0..4294967295`) -> `rax = kind` (`0..6`).

## arm64

Classify PostgreSQL §55.7 `Authentication` code -> `0..6`.

- ABI: `x0 = code` (`0..4294967295`) -> `x0 = kind` (`0..6`).

## wasm32

Classify PostgreSQL §55.7 `Authentication` code -> `0..6`.
