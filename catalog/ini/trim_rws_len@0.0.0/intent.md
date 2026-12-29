# ini/trim_rws_len@0.0.0

## x86_64

Return the byte length of `[buf, buf + len)` after trimming trailing ASCII horizontal and line whitespace (`' '`, `'\t'`, `'\r'`, `'\n'`).

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = trimmed_len` (`0..len`).
- Edge cases: `""` -> `0`; `"  \t\r\n"` -> `0`; `"  foo  \r\n"` -> `5`; `"abc"` -> `3`.

## arm64

Return the byte length of `[buf, buf + len)` after trimming trailing ASCII horizontal and line whitespace (`' '`, `'\t'`, `'\r'`, `'\n'`).

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = trimmed_len` (`0..len`).
- Edge cases: `""` -> `0`; `"  \t\r\n"` -> `0`; `"  foo  \r\n"` -> `5`; `"abc"` -> `3`.
