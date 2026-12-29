# pem/is_label_char@0.0.0

## x86_64

Return `1` if `ch` (`0..255`) is an RFC 7468 §3 PEM `labelchar` (`0x21..0x7e` excluding `'-'` `0x2d`), else `0`.

- ABI: `rdi = ch` (`0..255`) -> `rax = valid` (`0 | 1`).
- Edge cases: `'A'`, `'!'` (`0x21`), `'~'` (`0x7e`) -> `1`; `'-'` (`0x2d`), SP (`0x20`), DEL (`0x7f`) -> `0`.

## arm64

Return `1` if `ch` (`0..255`) is an RFC 7468 §3 PEM `labelchar` (`0x21..0x7e` excluding `'-'` `0x2d`), else `0`.

- ABI: `x0 = ch` (`0..255`) -> `x0 = valid` (`0 | 1`).
- Edge cases: `'A'`, `'!'` (`0x21`), `'~'` (`0x7e`) -> `1`; `'-'` (`0x2d`), SP (`0x20`), DEL (`0x7f`) -> `0`.
