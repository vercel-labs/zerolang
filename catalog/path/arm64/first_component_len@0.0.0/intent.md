# path-arm64/first_component_len@0.0.0

Return the byte length of the leading path component before the first `'/'` (`0x2F`) in `[path, path + len)`, or `len` if no `'/'` appears.

- ABI: `x0 = path` (readable, span `x1`), `x1 = len` (`0..profile.max_input_bytes`) -> `x0 = comp_len` (`0..len`).
- Edge cases: `""` -> `0`; `"/a/b"` -> `0`; `"a/b/c"` -> `1`; `"foo"` -> `3`; `"foo/"` -> `3`; `"../x"` -> `2`.
