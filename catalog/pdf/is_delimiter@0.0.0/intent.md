# pdf/is_delimiter@0.0.0

Return `1` if `ch` (`0..255`) is one of the 10 ISO 32000-1 §7.2.2 Table 2 PDF delimiter bytes (`( ) < > [ ] { } / %`), else `0`.

- ABI: `rdi = ch` (`0..255`) -> `rax = delim` (`0 | 1`).
- Edge cases: `'('`, `')'`, `'<'`, `'>'`, `'['`, `']'`, `'{'`, `'}'`, `'/'`, `'%'` -> `1`; `' '`, `'#'`, `'A'`, `'\'` -> `0`.
