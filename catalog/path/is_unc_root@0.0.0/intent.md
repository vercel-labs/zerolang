# path/is_unc_root@0.0.0

## x86_64

Return `1` if `[path, path + len)` starts with a Windows UNC network share root (`\\\\server\\share` or `//server/share` with non-empty server and share components and no NUL), else `0`.

- ABI: `rdi = path` (readable, span `rsi`), `rsi = len` -> `rax = is_unc` (`0 | 1`).
- Edge cases: `"\\\\srv\\sh"` -> `1`; `"//host/share/file"` -> `1`; `"\\\\srv\\"` -> `0`; `"\\\\\\sh"` -> `0`; `"/a/b"` -> `0`; `""` -> `0`.

## arm64

Return `1` if `[path, path + len)` starts with a Windows UNC network share root (`\\\\server\\share` or `//server/share` with non-empty server and share components and no NUL), else `0`.

- ABI: `x0 = path` (readable, span `x1`), `x1 = len` -> `x0 = is_unc` (`0 | 1`).
- Edge cases: `"\\\\srv\\sh"` -> `1`; `"//host/share/file"` -> `1`; `"\\\\srv\\"` -> `0`; `"\\\\\\sh"` -> `0`; `"/a/b"` -> `0`; `""` -> `0`.
