# path-arm64/skip_leading_slashes@0.0.0

Return the 0-based byte offset of the first non-`'/'` (`!= 0x2F`) byte in `[path, path + len)`, or `len` if empty or all slashes.

- ABI: `x0 = path` (readable, span `x1`), `x1 = len` (`0..profile.max_input_bytes`) -> `x0 = off` (`0..len`).
- Edge cases: `""` -> `0`; `"a/b"` -> `0`; `"/a"` -> `1`; `"///a/b"` -> `3`; `"////"` -> `4`.
