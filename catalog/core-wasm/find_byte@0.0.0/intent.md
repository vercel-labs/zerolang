# core-wasm/find_byte@0.0.0

Return the 0-based index of the first byte equal to `(uint8_t)needle` in `[buf, buf + len)`, or `len` if not found.

- Export: `find_byte` with signature `(i32 buf, i32 len, i32 needle) -> i32 index` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `core/find_byte@0.0.0`.
