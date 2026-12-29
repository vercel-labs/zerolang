# path/glob_has_meta@0.0.0

## x86_64

Return `1` if `[pat, pat + len)` contains any unescaped POSIX glob metacharacter (`'*'`, `'?'`, `'['`, `']'`), treating `'\\'` as escaping the immediately following byte; else `0`.

- ABI: `rdi = pat` (readable, span `rsi`), `rsi = len` (`0..profile.max_input_bytes`) -> `rax = has_meta` (`0 | 1`).
- Edge cases: `""` -> `0`; `"plain/file.rs"` -> `0`; `"*.rs"` -> `1`; `"a?b"` -> `1`; `"a[0-9]"` -> `1`; `"\\*"` -> `0`; `"\\\\*"` -> `1`; `"trail\\"` -> `0`.

## arm64

Return `1` if `[pat, pat + len)` contains any unescaped POSIX glob metacharacter (`'*'`, `'?'`, `'['`, `']'`), treating `'\\'` as escaping the immediately following byte; else `0`.

- ABI: `x0 = pat` (readable, span `x1`), `x1 = len` (`0..profile.max_input_bytes`) -> `x0 = has_meta` (`0 | 1`).
- Edge cases: `""` -> `0`; `"plain/file.rs"` -> `0`; `"*.rs"` -> `1`; `"a?b"` -> `1`; `"a[0-9]"` -> `1`; `"\\*"` -> `0`; `"\\\\*"` -> `1`; `"trail\\"` -> `0`.
