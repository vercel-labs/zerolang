# regex/group_end_off@0.0.0

## x86_64

Starting at `buf[0] == '('`, scan balanced regex grouping parentheses `(...)` (respecting `\` escapes, `[...]` character classes including leading literal `]` and `^]`, and inner POSIX `[:...:]`, `[=...=]`, and `[. ... .]` expressions) and return the byte offset of the matching closing `')'`, or `-1` if unbalanced/invalid.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = close_off` (`-1` or `1..len-1`).
- Edge cases: `"()"` -> `1`; `"(a(b)c)d"` -> `6`; `"([])])"` -> `5`; `"([^])])"` -> `6`; `"([[:alpha:])])"` -> `13`; `"([[=)=]])"` -> `8`; `"((a)"` -> `-1`.

## arm64

Starting at `buf[0] == '('`, scan balanced regex grouping parentheses `(...)` (respecting `\` escapes, `[...]` character classes including leading literal `]` and `^]`, and inner POSIX `[:...:]`, `[=...=]`, and `[. ... .]` expressions) and return the byte offset of the matching closing `')'`, or `-1` if unbalanced/invalid.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = close_off` (`-1` or `1..len-1`).
- Edge cases: `"()"` -> `1`; `"(a(b)c)d"` -> `6`; `"([])])"` -> `5`; `"([^])])"` -> `6`; `"([[:alpha:])])"` -> `13`; `"([[=)=]])"` -> `8`; `"((a)"` -> `-1`.
