# pdf/is_whitespace@0.0.0

## x86_64

Return `1` if `ch` (`0..255`) is one of the 6 ISO 32000-1 §7.2.2 Table 1 PDF white-space bytes (`0x00` NUL, `0x09` HT, `0x0a` LF, `0x0c` FF, `0x0d` CR, `0x20` SP), else `0`.

- ABI: `rdi = ch` (`0..255`) -> `rax = ws` (`0 | 1`).
- Edge cases: `0x00`, `0x09`, `0x0a`, `0x0c`, `0x0d`, `0x20` -> `1`; `0x0b` (VT is NOT PDF whitespace), `'/'`, `'A'` -> `0`.

## arm64

Return `1` if `ch` (`0..255`) is one of the 6 ISO 32000-1 §7.2.2 Table 1 PDF white-space bytes (`0x00` NUL, `0x09` HT, `0x0a` LF, `0x0c` FF, `0x0d` CR, `0x20` SP), else `0`.

- ABI: `x0 = ch` (`0..255`) -> `x0 = ws` (`0 | 1`).
- Edge cases: `0x00`, `0x09`, `0x0a`, `0x0c`, `0x0d`, `0x20` -> `1`; `0x0b` (VT is NOT PDF whitespace), `'/'`, `'A'` -> `0`.

## wasm32

Return `1` if `ch` is one of the 6 PDF whitespace bytes (`0, 9, 10, 12, 13, 32`), else `0`.

- ABI: `(ch: i32) -> ws: i32`.
