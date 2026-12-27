# path-wasm/has_dotdot

Return `1` if `[path, path + len)` contains any `'..'` parent-directory traversal path segment (bounded by start/end of buffer or `'/'`), else `0`.

- ABI: `(i32 path, i32 len) -> i32 has_dotdot` (WebAssembly32 linear memory).
- Edge cases: `".."` -> `1`; `"../a"` -> `1`; `"a/.."` -> `1`; `"a/../b"` -> `1`; `"."` -> `0`; `"..."` -> `0`; `"a/..b"` -> `0`; `"a/b.."` -> `0`.
