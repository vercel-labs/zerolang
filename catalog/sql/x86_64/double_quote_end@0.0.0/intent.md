# sql/double_quote_end@0.0.0

Starting at an opening double-quote (`buf[0] == '"'`), scan a non-empty ANSI SQL delimited identifier handling doubled-quote escapes `""`, returning the byte offset of the closing `'"'` (`>= 2`) or `-1` if empty (`""`), invalid, or unclosed.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = close_off` (`-1` or `>= 2`).
- Edge cases: `"\"a\""` -> `2`; `"\"a\"\"b\""` -> `5`; `"\"\"\"\""` -> `3`; `"\"\""` (empty identifier forbidden by ISO SQL:2016) -> `-1`; `"\"unclosed"` -> `-1`.
