# path/glob_literal_prefix_len@0.0.0

## x86_64

Return the byte length of the leading literal prefix of glob pattern `[pat, pat + len)` before the first metacharacter (`'*'`, `'?'`, `'['`, `'\'`, or `'{'`), or `len` if none.

- ABI: `rdi = pat` (readable, span `rsi`), `rsi = len` -> `rax = prefix_len` (`0..len`).
- Edge cases: `""` -> `0`; `"*.ts"` -> `0`; `"src/verify/*.ts"` -> `11`; `"a/b/c"` -> `5`; `"file?.txt"` -> `4`; `"foo[0-9]"` -> `3`; `"a\*b"` -> `1`; `"src/{a,b}"` -> `4`.

## arm64

Return the byte length of the leading literal prefix of glob pattern `[pat, pat + len)` before the first metacharacter (`'*'`, `'?'`, `'['`, `'\'`, or `'{'`), or `len` if none.

- ABI: `x0 = pat` (readable, span `x1`), `x1 = len` -> `x0 = prefix_len` (`0..len`).
- Edge cases: `""` -> `0`; `"*.ts"` -> `0`; `"src/verify/*.ts"` -> `11`; `"a/b/c"` -> `5`; `"file?.txt"` -> `4`; `"foo[0-9]"` -> `3`; `"a\*b"` -> `1`; `"src/{a,b}"` -> `4`.
