# path-arm64/dirname_len

Return the byte length of the POSIX directory prefix of `[path, path + len)`, ignoring trailing `'/'` and collapsing interior slashes while preserving root `'/'` as length `1`.

- ABI: `rdi = path` (read-only span), `rsi = len` (`0..profile.max_input_bytes`) -> `rax = dir_len` (`0..len`).
- Edge cases: `""` -> `0`; `"foo"` -> `0`; `"foo//"` -> `0`; `"/"` or `"///"` -> `1`; `"/foo//"` -> `1`; `"/a/b/c"` -> `4`; `"a/b//c/"` -> `3`.
