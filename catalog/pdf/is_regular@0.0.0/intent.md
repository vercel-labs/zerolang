# pdf/is_regular@0.0.0

## x86_64

Return `1` if `ch` (`0..255`) is an ISO 32000-1 §7.2.2 PDF regular character (neither white-space nor delimiter), else `0`.

- ABI: `rdi = ch` (`0..255`) -> `rax = regular` (`0 | 1`).
- Edge cases: `'A'`, `'0'`, `'#'`, `0x80` -> `1`; NUL (`0x00`), SP (`0x20`), `'/'`, `'%'`, `'('` -> `0`.

## arm64

Return `1` if `ch` (`0..255`) is an ISO 32000-1 §7.2.2 PDF regular character (neither white-space nor delimiter), else `0`.

- ABI: `x0 = ch` (`0..255`) -> `x0 = regular` (`0 | 1`).
- Edge cases: `'A'`, `'0'`, `'#'`, `0x80` -> `1`; NUL (`0x00`), SP (`0x20`), `'/'`, `'%'`, `'('` -> `0`.

## wasm32

Return `1` if `ch` is a PDF regular byte (neither whitespace nor delimiter), else `0`.

- ABI: `(ch: i32) -> regular: i32`.
