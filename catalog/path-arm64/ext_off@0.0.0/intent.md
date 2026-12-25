# path-arm64/ext_off

Return the 0-based byte offset of the last `'.'` (`0x2E`) strictly after the start of the final path component (POSIX/Go `filepath.Ext` semantics), or `-1` if no extension exists.

- ABI: `x0 = path` (read-only span), `x1 = len` (`0..profile.max_input_bytes`) -> `x0 = offset` (`-1` or `1..len-1`).
- Edge cases: `""` -> `-1`; `".bashrc"` -> `-1`; `"/a/.env"` -> `-1`; `"a.b/c"` -> `-1`; `"a.tar.gz"` -> `5`; `"a.txt/"` -> `-1`.
