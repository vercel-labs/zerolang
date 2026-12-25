# path-arm64/dirname_len

Return the byte length of the POSIX directory prefix of `[path, path + len)`, ignoring trailing `'/'` and collapsing interior slashes while preserving root `'/'` as length `1`.

- ABI: `x0 = path` (read-only span), `x1 = len` (`0..profile.max_input_bytes`) -> `x0 = dir_len` (`0..len`).
- Edge cases: `""` -> `0`; `"foo"` -> `0`; `"foo//"` -> `0`; `"/"` or `"///"` -> `1`; `"/foo//"` -> `1`; `"/a/b/c"` -> `4`; `"a/b//c/"` -> `3`.
