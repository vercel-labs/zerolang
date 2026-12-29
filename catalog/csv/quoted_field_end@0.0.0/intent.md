# csv/quoted_field_end@0.0.0

## x86_64

Starting at an opening double-quote (`buf[0] == '"'`), scan an RFC 4180 quoted CSV field (handling doubled-quote escapes `""`) and return the byte offset of the closing `'"'`, or `-1` if `len < 2`, `buf[0] != '"'`, or unclosed.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = close_off` (`-1` or closing `'"'` offset).
- Edge cases: `"\"\""` -> `1`; `"\"a,b\",c"` -> `4`; `"\"a\"\"b\""` -> `5`; `"\"\"\"\""` -> `3`; `"\"a\"\""` (unclosed) -> `-1`; `"abc"` -> `-1`.

## arm64

Starting at an opening double-quote (`buf[0] == '"'`), scan an RFC 4180 quoted CSV field (handling doubled-quote escapes `""`) and return the byte offset of the closing `'"'`, or `-1` if `len < 2`, `buf[0] != '"'`, or unclosed.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = close_off` (`-1` or closing `'"'` offset).
- Edge cases: `"\"\""` -> `1`; `"\"a,b\",c"` -> `4`; `"\"a\"\"b\""` -> `5`; `"\"\"\"\""` -> `3`; `"\"a\"\""` (unclosed) -> `-1`; `"abc"` -> `-1`.
