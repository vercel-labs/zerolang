# path/is_win_drive_abs@0.0.0

## x86_64

Return `1` if `[path, path + len)` begins with a Windows drive-letter absolute root (`len >= 3`, `[A-Za-z]:\\` or `[A-Za-z]:/`), else `0`.

- ABI: `rdi = path` (readable, span `rsi`), `rsi = len` -> `rax = is_drive_abs` (`0 | 1`).
- Edge cases: `"C:\\Windows"` -> `1`; `"d:/src"` -> `1`; `"C:"`, `"C:rel"`, `"1:\\a"`, `"/usr/bin"`, `""` -> `0`.

## arm64

Return `1` if `[path, path + len)` begins with a Windows drive-letter absolute root (`len >= 3`, `[A-Za-z]:\\` or `[A-Za-z]:/`), else `0`.

- ABI: `x0 = path` (readable, span `x1`), `x1 = len` -> `x0 = is_drive_abs` (`0 | 1`).
- Edge cases: `"C:\\Windows"` -> `1`; `"d:/src"` -> `1`; `"C:"`, `"C:rel"`, `"1:\\a"`, `"/usr/bin"`, `""` -> `0`.
