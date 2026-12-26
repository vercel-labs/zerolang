# core-wasm/fmt_u64_dec@0.0.0

Formats unsigned 64-bit `val` as minimal ASCII decimal (`1..20` bytes, no NUL) into `dst`, returning `written`.

- Export: `fmt_u64_dec` with signature `(i32 dst, i64 val) -> i32 written` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: Accepts any `dst <= 65516` (20-byte span within the 65536-byte linear memory page). If `dst > 65516`, performs zero writes and returns `0`.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "mem_write"`.
- Parity counterpart of `core/fmt_u64_dec@0.0.0`.
