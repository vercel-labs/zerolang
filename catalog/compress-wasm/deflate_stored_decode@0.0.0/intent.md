# compress-wasm/deflate_stored_decode@0.0.0

Validate and decode one RFC 1951 §3.2.4 stored DEFLATE block from `[src, src + src_len)` into disjoint `[dst, dst + src_len)`, returning decoded length or `-1` without modifying `dst`.

- Export: `deflate_stored_decode` with signature `(i32 dst, i32 src, i32 src_len) -> i32 out_len` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: Accepts any `src_len in [5, 4096]` with `[src, src + src_len)` and `[dst, dst + src_len)` inside `[0, 65536]`. Out-of-bounds or invalid headers perform zero writes and fail closed with `-1`.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "mem_write"`.
- Parity counterpart of `compress/deflate_stored_decode@0.0.0`.
