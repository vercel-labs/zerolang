# path-arm64/filename_valid_posix@0.0.0

Return `1` if `[name, name + len)` is a valid single POSIX filename component (`1 <= len <= 255`, no `'/'` or NUL, and neither `"."` nor `".."`), else `0`.

- ABI: `x0 = name` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: `""` -> `0`; `"."` -> `0`; `".."` -> `0`; `"..."` -> `1`; `"a/b"` -> `0`; `"a\0b"` -> `0`; `"file.txt"` -> `1`; 255 bytes -> `1`; 256 bytes -> `0`.
