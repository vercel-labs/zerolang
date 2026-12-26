# core-wasm/memchr@0.0.0

Scan `[buf, buf + len)` left to right for `(uint8_t)byte`, returning the linear-memory address `buf + i` when found or `0` when absent.

- Export: `memchr` with signature `(i32 buf, i32 len, i32 byte) -> i32 found` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `core/memchr@0.0.0`.
