# path-wasm/ext_off

Return the 0-based byte offset of the last `'.'` (`0x2E`) strictly after the start of the final path component (POSIX/Go `filepath.Ext` semantics), or `-1` if no extension exists.

- ABI: `(i32 path, i32 len) -> i32 offset` (WebAssembly32 linear memory).
- Edge cases: `""` -> `-1`; `".bashrc"` -> `-1`; `"/a/.env"` -> `-1`; `"a.b/c"` -> `-1`; `"a.tar.gz"` -> `5`; `"a.txt/"` -> `-1`.
