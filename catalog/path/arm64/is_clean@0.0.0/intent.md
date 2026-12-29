# path-arm64/is_clean@0.0.0

Return `1` if `[path, path + len)` is a canonical clean POSIX path: non-empty, no NUL (`0x00`) bytes, no consecutive `'/'`, no trailing `'/'` (except root `"/"`), and no `'.'` or `'..'` path segments; else `0`.

- ABI: `x0 = path` (read-only span, align 1), `x1 = len` (`0..profile.max_input_bytes`) -> `x0 = is_clean` (`1` if canonical clean POSIX path, else `0`).
- Edge cases: `""` -> `0`; `"/"` -> `1`; `"//"` -> `0`; `"/a/b"` -> `1`; `"/a/b/"` -> `0`; `"a/b"` -> `1`; `"a//b"` -> `0`; `"."` -> `0`; `".."` -> `0`; `"..."` -> `1`; `".bashrc"` -> `1`; `"a/./b"` -> `0`; `"a/../b"` -> `0`; `"a\0b"` -> `0`.
