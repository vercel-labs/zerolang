# path/has_dotdot@0.0.0

## x86_64

Return `1` if `[path, path + len)` contains any `'..'` parent-directory traversal path segment (bounded by start/end of buffer or `'/'`), else `0`.

- ABI: `rdi = path` (read-only span), `rsi = len` (`0..profile.max_input_bytes`) -> `rax = 0 | 1`.
- Edge cases: `".."` -> `1`; `"../a"` -> `1`; `"a/.."` -> `1`; `"a/../b"` -> `1`; `"."` -> `0`; `"..."` -> `0`; `"a/..b"` -> `0`; `"a/b.."` -> `0`.

## arm64

Return `1` if `[path, path + len)` contains any `'..'` parent-directory traversal path segment (bounded by start/end of buffer or `'/'`), else `0`.

- ABI: `x0 = path` (read-only span), `x1 = len` (`0..profile.max_input_bytes`) -> `x0 = 0 | 1`.
- Edge cases: `".."` -> `1`; `"../a"` -> `1`; `"a/.."` -> `1`; `"a/../b"` -> `1`; `"."` -> `0`; `"..."` -> `0`; `"a/..b"` -> `0`; `"a/b.."` -> `0`.

## wasm32

Return `1` if `[path, path + len)` contains any `'..'` parent-directory traversal path segment (bounded by start/end of buffer or `'/'`), else `0`.

- ABI: `(i32 path, i32 len) -> i32 has_dotdot` (WebAssembly32 linear memory).
- Edge cases: `".."` -> `1`; `"../a"` -> `1`; `"a/.."` -> `1`; `"a/../b"` -> `1`; `"."` -> `0`; `"..."` -> `0`; `"a/..b"` -> `0`; `"a/b.."` -> `0`.
