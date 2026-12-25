# path-arm64/basename_off

Return the 0-based byte offset where the final non-slash path component begins in `[path, path + len)`, ignoring trailing `'/'` (`0x2F`) bytes.

- ABI: `x0 = path` (read-only span), `x1 = len` (`0..profile.max_input_bytes`) -> `x0 = offset` (`0..len`).
- Edge cases: empty `""` -> `0`; all-slashes `"///"` -> `0`; `"foo"` -> `0`; `"/foo"` -> `1`; `"/a/b/c///"` -> `5`.
