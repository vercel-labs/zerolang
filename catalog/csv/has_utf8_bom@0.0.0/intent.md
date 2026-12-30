# csv/has_utf8_bom@0.0.0

## x86_64

Return `1` if `len >= 3` and `[buf, buf + 3)` begins with the UTF-8 Byte Order Mark (`0xEF 0xBB 0xBF`, commonly emitted by spreadsheet CSV exporters), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = has_bom` (`0 | 1`).

## arm64

Return `1` iff `len >= 3` and `buf[0..3] == EF BB BF`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = has_bom` (`0 | 1`).

## wasm32

Return `1` iff `len >= 3` and `buf[0..3] == EF BB BF`, else `0`.
