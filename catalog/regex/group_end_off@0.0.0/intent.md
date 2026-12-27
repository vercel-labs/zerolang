# regex/group_end_off@0.0.0

Starting at `buf[0] == '('`, scan balanced regex grouping parentheses `(...)` (respecting `\` escapes and `[...]` character classes where parentheses are literal) and return the byte offset of the matching closing `')'`, or `-1` if unbalanced/invalid.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = close_off` (`-1` or `1..len-1`).
- Edge cases: `"()"` -> `1`; `"(a(b)c)d"` -> `6`; `"([)]a)"` -> `5`; `"(a\\)b)"` -> `5`; `"((a)"` -> `-1`; `"abc)"` -> `-1`.
