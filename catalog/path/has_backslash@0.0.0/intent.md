# path/has_backslash@0.0.0

Return `1` if path `[path, path + len)` contains any Windows backslash byte `'\\'` (`0x5C`), else `0`.

- ABI: `rdi = path` (readable, span `rsi`), `rsi = len` -> `rax = has_bslash` (`0 | 1`).
- Edge cases: `""` -> `0`; `"a/b/c"` -> `0`; `"a\\b"` -> `1`; `"\\"` -> `1`; `"C:\\dir"` -> `1`.
