# path-arm64/basename_len@0.0.0

Return the byte length of the final non-slash path component in `[path, path + len)`, ignoring trailing `'/'` (`0x2F`) bytes (returns `0` for empty or all-slash inputs).

- ABI: `x0 = path` (readable, span `x1`), `x1 = len` (`0..profile.max_input_bytes`) -> `x0 = base_len`.
- Edge cases: `""` -> `0`; `"///"` -> `0`; `"foo"` -> `3`; `"/a/b/bar///"` -> `3`; `"/a"` -> `1`.
