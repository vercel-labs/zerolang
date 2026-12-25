# path-arm64/basename_off

Return the 0-based byte offset where the final non-slash path component begins in `[path, path + len)`, ignoring trailing `'/'` (`0x2F`) bytes.

- ABI: `rdi = path` (read-only span), `rsi = len` (`0..profile.max_input_bytes`) -> `rax = offset` (`0..len`).
- Edge cases: empty `""` -> `0`; all-slashes `"///"` -> `0`; `"foo"` -> `0`; `"/foo"` -> `1`; `"/a/b/c///"` -> `5`.
