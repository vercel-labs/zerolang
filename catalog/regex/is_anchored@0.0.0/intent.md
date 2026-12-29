# regex/is_anchored@0.0.0

## x86_64

Return a 2-bit anchor mask (`0..3`) for regex pattern `[pat, pat + len)`: bit 0 (`1`) if `pat` starts with `'^'`, bit 1 (`2`) if `pat` ends with an unescaped `'$'` (preceded by an even number of `'\\'`).

- ABI: `rdi = pat` (readable, span `rsi`), `rsi = len` -> `rax = mask` (`0..3`).
- Edge cases: `""` -> `0`; `"^foo"` -> `1`; `"foo$"` -> `2`; `"^foo$"` -> `3`; `"^foo\\$"` (escaped `$`) -> `1`; `"foo\\\\$"` (escaped `\` before `$`) -> `2`; `"^$"` -> `3`.

## arm64

Return a 2-bit anchor mask (`0..3`) for regex pattern `[pat, pat + len)`: bit 0 (`1`) if `pat` starts with `'^'`, bit 1 (`2`) if `pat` ends with an unescaped `'$'` (preceded by an even number of `'\\'`).

- ABI: `x0 = pat` (readable, span `x1`), `x1 = len` -> `x0 = mask` (`0..3`).
- Edge cases: `""` -> `0`; `"^foo"` -> `1`; `"foo$"` -> `2`; `"^foo$"` -> `3`; `"^foo\\$"` (escaped `$`) -> `1`; `"foo\\\\$"` (escaped `\` before `$`) -> `2`; `"^$"` -> `3`.
