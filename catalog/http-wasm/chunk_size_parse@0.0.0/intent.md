# http-wasm/chunk_size_parse@0.0.0

Parse an RFC 9112 HTTP/1.1 chunk-size line prefix (1..13 hex digits terminated by `\r\n` or `;`), returning the decoded `i64` chunk size (`0..0x000fffffffffffff`) or `-1`.

- Export: `chunk_size_parse` with signature `(i32 buf, i32 len) -> i64 chunk_size` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Bounds: Accepts `[buf, buf + len)` per `entry_preconditions` (`max_len: 4096`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `http/chunk_size_parse@0.0.0`.
