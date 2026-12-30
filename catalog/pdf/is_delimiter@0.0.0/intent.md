# pdf/is_delimiter@0.0.0

## x86_64

Return `1` if `ch` (`0..255`) is one of the 10 ISO 32000-1 §7.2.2 Table 2 PDF delimiter bytes (`( ) < > [ ] { } / %`), else `0`.

- ABI: `rdi = ch` (`0..255`) -> `rax = delim` (`0 | 1`).
- Edge cases: `'('`, `')'`, `'<'`, `'>'`, `'['`, `']'`, `'{'`, `'}'`, `'/'`, `'%'` -> `1`; `' '`, `'#'`, `'A'`, `'\'` -> `0`.

## arm64

Return `1` if `ch` (`0..255`) is one of the 10 ISO 32000-1 §7.2.2 Table 2 PDF delimiter bytes (`( ) < > [ ] { } / %`), else `0`.

- ABI: `x0 = ch` (`0..255`) -> `x0 = delim` (`0 | 1`).
- Edge cases: `'('`, `')'`, `'<'`, `'>'`, `'['`, `']'`, `'{'`, `'}'`, `'/'`, `'%'` -> `1`; `' '`, `'#'`, `'A'`, `'\'` -> `0`.

## wasm32

Return `1` if `ch` is one of the 10 PDF delimiter bytes, else `0`.

- ABI: `(ch: i32) -> delim: i32`.
