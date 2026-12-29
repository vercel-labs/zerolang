# path/is_safe_rel@0.0.0

## x86_64

Return `1` if `[path, path + len)` is a safe relative POSIX path: non-empty, not starting with `'/'`, containing no NUL (`0x00`) bytes, and containing no `'..'` parent-traversal component; else `0`.

- ABI: `rdi = path` (read-only span, align 1), `rsi = len` (`0..profile.max_input_bytes`) -> `rax = is_safe_rel` (`1` if safe relative path without `'..'` or NUL, else `0`).
- Edge cases: `""` -> `0`; `"/"` -> `0`; `"/a"` -> `0`; `".."` -> `0`; `"../a"` -> `0`; `"a/.."` -> `0`; `"a/../b"` -> `0`; `"a\0b"` -> `0`; `"."` -> `1`; `"./a"` -> `1`; `"a/b/"` -> `1`; `"a/..b"` -> `1`; `"..."` -> `1`.

## arm64

Return `1` if `[path, path + len)` is a safe relative POSIX path: non-empty, not starting with `'/'`, containing no NUL (`0x00`) bytes, and containing no `'..'` parent-traversal component; else `0`.

- ABI: `x0 = path` (read-only span, align 1), `x1 = len` (`0..profile.max_input_bytes`) -> `x0 = is_safe_rel` (`1` if safe relative path without `'..'` or NUL, else `0`).
- Edge cases: `""` -> `0`; `"/"` -> `0`; `"/a"` -> `0`; `".."` -> `0`; `"../a"` -> `0`; `"a/.."` -> `0`; `"a/../b"` -> `0`; `"a\0b"` -> `0`; `"."` -> `1`; `"./a"` -> `1`; `"a/b/"` -> `1`; `"a/..b"` -> `1`; `"..."` -> `1`.
