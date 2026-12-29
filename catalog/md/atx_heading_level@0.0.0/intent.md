# md/atx_heading_level@0.0.0

## x86_64

Parse a CommonMark §4.2 ATX heading prefix in `[line, line + len)`: after `0..3` leading spaces, return the heading level `1..6` if `1..6` `'#'` characters are followed by EOF, SP, HTAB, CR, or LF; else `0`.

- ABI: `rdi = line` (readable, span `rsi`), `rsi = len` -> `rax = level` (`0..6`).
- Edge cases: `"# Hi"` -> `1`; `"   ###### H6"` -> `6`; `"##"` -> `2`; `"    # code"` (4 spaces) -> `0`; `"####### 7"` -> `0`; `"#nospace"` -> `0`.

## arm64

Parse a CommonMark §4.2 ATX heading prefix in `[line, line + len)`: after `0..3` leading spaces, return the heading level `1..6` if `1..6` `'#'` characters are followed by EOF, SP, HTAB, CR, or LF; else `0`.

- ABI: `x0 = line` (readable, span `x1`), `x1 = len` -> `x0 = level` (`0..6`).
- Edge cases: `"# Hi"` -> `1`; `"   ###### H6"` -> `6`; `"##"` -> `2`; `"    # code"` (4 spaces) -> `0`; `"####### 7"` -> `0`; `"#nospace"` -> `0`.
