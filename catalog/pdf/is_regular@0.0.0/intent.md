# pdf/is_regular@0.0.0

Return `1` if `ch` (`0..255`) is an ISO 32000-1 §7.2.2 PDF regular character (neither white-space nor delimiter), else `0`.

- ABI: `rdi = ch` (`0..255`) -> `rax = regular` (`0 | 1`).
- Edge cases: `'A'`, `'0'`, `'#'`, `0x80` -> `1`; NUL (`0x00`), SP (`0x20`), `'/'`, `'%'`, `'('` -> `0`.
