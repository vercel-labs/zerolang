# mem-wasm/memzero_explicit@0.0.0

Zero every byte in `[dst, dst + len)` and return `len`.

- Export: `memzero_explicit` with signature `(i32 dst, i32 len) -> i32 written` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "mem_write"`.
- Parity counterpart of `mem/memzero_explicit@0.0.0`.
