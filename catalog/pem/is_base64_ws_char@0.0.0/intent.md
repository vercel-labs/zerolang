# pem/is_base64_ws_char@0.0.0

## x86_64

Return `1` if `ch` (`0..255`) is a valid RFC 7468 §2 PEM body byte: Base64 (`[A-Za-z0-9+/=]`) or whitespace (`SP`, `HT`, `LF`, `CR`), else `0`.

- ABI: `rdi = ch` (`0..255`) -> `rax = valid` (`0 | 1`).
- Edge cases: `'A'`, `'z'`, `'0'`, `'+'`, `'/'`, `'='`, `' '`, `'\n'`, `'\r'`, `'\t'` -> `1`; `'-'`, `'_'`, `0x00`, `0x80` -> `0`.

## arm64

Return `1` if `ch` (`0..255`) is a valid RFC 7468 §2 PEM body byte: Base64 (`[A-Za-z0-9+/=]`) or whitespace (`SP`, `HT`, `LF`, `CR`), else `0`.

- ABI: `x0 = ch` (`0..255`) -> `x0 = valid` (`0 | 1`).
- Edge cases: `'A'`, `'z'`, `'0'`, `'+'`, `'/'`, `'='`, `' '`, `'\n'`, `'\r'`, `'\t'` -> `1`; `'-'`, `'_'`, `0x00`, `0x80` -> `0`.
