# path-wasm/basename_off

Return the 0-based byte offset where the final non-slash path component begins in `[path, path + len)`, ignoring trailing `'/'` (`0x2F`) bytes.

- ABI: `(i32 path, i32 len) -> i32 offset` (WebAssembly32 linear memory).
- Edge cases: empty `""` -> `0`; all-slashes `"///"` -> `0`; `"foo"` -> `0`; `"/foo"` -> `1`; `"/a/b/c///"` -> `5`.
