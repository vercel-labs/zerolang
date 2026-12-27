# path-arm64/is_root_only@0.0.0

Return `1` if POSIX path `[path, path + len)` is non-empty and consists exclusively of `'/'` (`0x2F`) bytes, else `0`.

- ABI: `x0 = path` (readable, span `x1`), `x1 = len` -> `x0 = is_root` (`0 | 1`).
- Edge cases: `""` -> `0`; `"/"` -> `1`; `"//"` -> `1`; `"///"` -> `1`; `"/a"` -> `0`; `"a/"` -> `0`; `"."` -> `0`.
