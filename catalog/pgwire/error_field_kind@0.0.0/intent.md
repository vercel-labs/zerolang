# pgwire/error_field_kind@0.0.0

## x86_64

Classify a PostgreSQL §55.8 ErrorResponse / NoticeResponse field type byte `code` (`0..255`):
- `1`: Severity (`'S'` localized or `'V'` non-localized)
- `2`: SQLSTATE Code (`'C'`)
- `3`: Message (`'M'`)
- `4`: Detail (`'D'`)
- `5`: Hint (`'H'`)
- `6`: Position (`'P'` or `'p'` internal)
- `0`: Other / terminator

- ABI: `rdi = code` (`0..255`) -> `rax = kind` (`0..6`).

## arm64

Classify PostgreSQL §55.8 ErrorResponse field type byte -> `0..6`.

- ABI: `x0 = code` (`0..255`) -> `x0 = kind` (`0..6`).

## wasm32

Classify PostgreSQL §55.8 ErrorResponse field type byte -> `0..6`.
