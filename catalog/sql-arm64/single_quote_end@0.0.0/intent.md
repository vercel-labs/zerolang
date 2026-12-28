# sql-arm64/single_quote_end@0.0.0

Starting at an opening single-quote (`buf[0] == '\''`), scan an ANSI SQL string literal handling doubled-quote escapes `''`, returning the byte offset of the closing `'\''` or `-1` if invalid/unclosed.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = close_off` (`-1` or closing `'\''` offset).
- Edge cases: `"''"` -> `1`; `"'it''s'"` -> `6`; `"''''"` -> `3`; `"'abc' rest"` -> `4`; `"'a''"` (unclosed) -> `-1`; `"abc"` -> `-1`.
