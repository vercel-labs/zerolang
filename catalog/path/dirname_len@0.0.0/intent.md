# path/dirname_len@0.0.0

## x86_64

Return the byte length of the POSIX directory prefix of `[path, path + len)`, ignoring trailing `'/'` and collapsing interior slashes while preserving root `'/'` as length `1`.

- ABI: `rdi = path` (read-only span), `rsi = len` (`0..profile.max_input_bytes`) -> `rax = dir_len` (`0..len`).
- Edge cases: `""` -> `0`; `"foo"` -> `0`; `"foo//"` -> `0`; `"/"` or `"///"` -> `1`; `"/foo//"` -> `1`; `"/a/b/c"` -> `4`; `"a/b//c/"` -> `3`.

## arm64

Return the byte length of the POSIX directory prefix of `[path, path + len)`, ignoring trailing `'/'` and collapsing interior slashes while preserving root `'/'` as length `1`.

- ABI: `x0 = path` (read-only span), `x1 = len` (`0..profile.max_input_bytes`) -> `x0 = dir_len` (`0..len`).
- Edge cases: `""` -> `0`; `"foo"` -> `0`; `"foo//"` -> `0`; `"/"` or `"///"` -> `1`; `"/foo//"` -> `1`; `"/a/b/c"` -> `4`; `"a/b//c/"` -> `3`.

## wasm32

Return the byte length of the POSIX directory prefix of `[path, path + len)`, ignoring trailing `'/'` and collapsing interior slashes while preserving root `'/'` as length `1`.

- ABI: `(i32 path, i32 len) -> i32 dir_len` (WebAssembly32 linear memory).
- Edge cases: `""` -> `0`; `"foo"` -> `0`; `"foo//"` -> `0`; `"/"` or `"///"` -> `1`; `"/foo//"` -> `1`; `"/a/b/c"` -> `4`; `"a/b//c/"` -> `3`.
