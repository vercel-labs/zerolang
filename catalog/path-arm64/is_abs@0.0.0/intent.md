# path-arm64/is_abs@0.0.0

Return `1` if `[path, path + len)` is a POSIX absolute path (`len >= 1` and `path[0] == '/'` / `0x2F`), else `0`.

- ABI: `x0 = path` (read-only span, align 1), `x1 = len` (`0..profile.max_input_bytes`) -> `x0 = is_abs` (`1` if `len >= 1` and `path[0] == '/'`, else `0`).
- Edge cases: `""` -> `0`; `"/"` -> `1`; `"/a/b"` -> `1`; `"a/b"` -> `0`; `"./a"` -> `0`; `"../a"` -> `0`; `"//"` -> `1`.
