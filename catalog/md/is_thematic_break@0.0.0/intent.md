# md/is_thematic_break@0.0.0

## x86_64

Return `1` if `[line, line + len)` is a CommonMark §4.1 thematic break (`0..3` leading spaces, then `>= 3` matching `'-'`, `'*'`, or `'_'` characters with only SP/HTAB between or after and optional trailing CR/LF), else `0`.

- ABI: `rdi = line` (readable, span `rsi`), `rsi = len` -> `rax = is_break` (`0 | 1`).
- Edge cases: `"---"`, `" * * * "`, `"   ___\r\n"` -> `1`; `"--"`, `"-*-"`, `"--- a"`, `"    ---"` (4 spaces) -> `0`.

## arm64

Return `1` if `[line, line + len)` is a CommonMark §4.1 thematic break (`0..3` leading spaces, then `>= 3` matching `'-'`, `'*'`, or `'_'` characters with only SP/HTAB between or after and optional trailing CR/LF), else `0`.

- ABI: `x0 = line` (readable, span `x1`), `x1 = len` -> `x0 = is_break` (`0 | 1`).
- Edge cases: `"---"`, `" * * * "`, `"   ___\r\n"` -> `1`; `"--"`, `"-*-"`, `"--- a"`, `"    ---"` (4 spaces) -> `0`.
