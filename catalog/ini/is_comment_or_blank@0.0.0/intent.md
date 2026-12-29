# ini/is_comment_or_blank@0.0.0

## x86_64

Return `1` if INI/dotenv line `[line, line + len)` is blank or starts with a `'#'` or `';'` comment after optional leading SP/HTAB, else `0`.

- ABI: `rdi = line` (readable, span `rsi`), `rsi = len` -> `rax = skip` (`0 | 1`).
- Edge cases: `""` -> `1`; `"  \t\r\n"` -> `1`; `"  ; comment"` -> `1`; `"# note"` -> `1`; `"  [sec]"` -> `0`; `"k=v"` -> `0`.

## arm64

Return `1` if INI/dotenv line `[line, line + len)` is blank or starts with a `'#'` or `';'` comment after optional leading SP/HTAB, else `0`.

- ABI: `x0 = line` (readable, span `x1`), `x1 = len` -> `x0 = skip` (`0 | 1`).
- Edge cases: `""` -> `1`; `"  \t\r\n"` -> `1`; `"  ; comment"` -> `1`; `"# note"` -> `1`; `"  [sec]"` -> `0`; `"k=v"` -> `0`.
