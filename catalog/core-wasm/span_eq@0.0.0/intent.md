# core-wasm/span_eq@0.0.0

Return `1` if `(a_ptr, a_len)` and `(b_ptr, b_len)` have equal length and identical bytes, else `0`.

- Export: `span_eq` with signature `(i32 a_ptr, i32 a_len, i32 b_ptr, i32 b_len) -> i32 equal` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: accepts any in-bounds spans `[a_ptr, a_ptr + a_len)` and `[b_ptr, b_ptr + b_len)` anywhere within the 65536-byte linear memory page with `a_len <= 4096`. If lengths differ, `a_len > 4096`, or either span exceeds `65536` (including 32-bit wrap), fails closed by returning `0`.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `core/span_eq@0.0.0`.
