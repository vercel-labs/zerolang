# path/basename_off@0.0.0

## x86_64

Return the 0-based byte offset where the final non-slash path component begins in `[path, path + len)`, ignoring trailing `'/'` (`0x2F`) bytes.

- ABI: `rdi = path` (read-only span), `rsi = len` (`0..profile.max_input_bytes`) -> `rax = offset` (`0..len`).
- Edge cases: empty `""` -> `0`; all-slashes `"///"` -> `0`; `"foo"` -> `0`; `"/foo"` -> `1`; `"/a/b/c///"` -> `5`.

## arm64

Return the 0-based byte offset where the final non-slash path component begins in `[path, path + len)`, ignoring trailing `'/'` (`0x2F`) bytes.

- ABI: `x0 = path` (read-only span), `x1 = len` (`0..profile.max_input_bytes`) -> `x0 = offset` (`0..len`).
- Edge cases: empty `""` -> `0`; all-slashes `"///"` -> `0`; `"foo"` -> `0`; `"/foo"` -> `1`; `"/a/b/c///"` -> `5`.

## wasm32

Return the 0-based byte offset where the final non-slash path component begins in `[path, path + len)`, ignoring trailing `'/'` (`0x2F`) bytes.

- ABI: `(i32 path, i32 len) -> i32 offset` (WebAssembly32 linear memory).
- Edge cases: empty `""` -> `0`; all-slashes `"///"` -> `0`; `"foo"` -> `0`; `"/foo"` -> `1`; `"/a/b/c///"` -> `5`.
