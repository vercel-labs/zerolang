# mem-wasm/memrchr@0.0.0

Scan `[buf, buf + len)` from right to left for the last byte equal to `(uint8_t)needle`, returning its 0-based index or `-1` if absent.

- Export: `memrchr` with signature `(i32 buf, i32 len, i32 needle) -> i32 index` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `mem/memrchr@0.0.0`.
