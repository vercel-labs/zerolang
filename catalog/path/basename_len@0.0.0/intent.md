# path/basename_len@0.0.0

Return the byte length of the final non-slash path component in `[path, path + len)`, ignoring trailing `'/'` (`0x2F`) bytes (returns `0` for empty or all-slash inputs).

- ABI: `rdi = path` (readable, span `rsi`), `rsi = len` (`0..profile.max_input_bytes`) -> `rax = base_len`.
- Edge cases: `""` -> `0`; `"///"` -> `0`; `"foo"` -> `3`; `"/a/b/bar///"` -> `3`; `"/a"` -> `1`.
