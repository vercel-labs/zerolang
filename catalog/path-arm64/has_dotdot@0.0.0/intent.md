# path-arm64/has_dotdot

Return `1` if `[path, path + len)` contains any `'..'` parent-directory traversal path segment (bounded by start/end of buffer or `'/'`), else `0`.

- ABI: `rdi = path` (read-only span), `rsi = len` (`0..profile.max_input_bytes`) -> `rax = 0 | 1`.
- Edge cases: `".."` -> `1`; `"../a"` -> `1`; `"a/.."` -> `1`; `"a/../b"` -> `1`; `"."` -> `0`; `"..."` -> `0`; `"a/..b"` -> `0`; `"a/b.."` -> `0`.
