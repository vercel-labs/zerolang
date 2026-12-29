# ini/inline_comment_off@0.0.0

## x86_64

Return the 0-based byte offset of the first unquoted inline comment marker (`'#'` or `';'`) in INI/dotenv value `[val, val + len)` (ignoring markers inside `'...'` and `"..."` with backslash escapes), or `len` if none.

- ABI: `rdi = val` (readable, span `rsi`), `rsi = len` -> `rax = cmt_off` (`0..len`).
- Edge cases: `"hello # cmt"` -> `6`; `"\"a#b\" ; cmt"` -> `6`; `"'a;b'#c"` -> `5`; `"\"\\\"#\"#end"` -> `7`; `"plain"` -> `5`.

## arm64

Return the 0-based byte offset of the first unquoted inline comment marker (`'#'` or `';'`) in INI/dotenv value `[val, val + len)` (ignoring markers inside `'...'` and `"..."` with backslash escapes), or `len` if none.

- ABI: `x0 = val` (readable, span `x1`), `x1 = len` -> `x0 = cmt_off` (`0..len`).
- Edge cases: `"hello # cmt"` -> `6`; `"\"a#b\" ; cmt"` -> `6`; `"'a;b'#c"` -> `5`; `"\"\\\"#\"#end"` -> `7`; `"plain"` -> `5`.
