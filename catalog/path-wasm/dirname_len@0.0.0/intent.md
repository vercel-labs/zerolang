# path-wasm/dirname_len

Return the byte length of the POSIX directory prefix of `[path, path + len)`, ignoring trailing `'/'` and collapsing interior slashes while preserving root `'/'` as length `1`.

- ABI: `(i32 path, i32 len) -> i32 dir_len` (WebAssembly32 linear memory).
- Edge cases: `""` -> `0`; `"foo"` -> `0`; `"foo//"` -> `0`; `"/"` or `"///"` -> `1`; `"/foo//"` -> `1`; `"/a/b/c"` -> `4`; `"a/b//c/"` -> `3`.
