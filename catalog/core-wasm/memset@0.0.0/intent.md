# core-wasm/memset@0.0.0

Fill `dst[0..len-1]` with `(uint8_t)byte` in linear memory and return `dst`.

- Export: `memset` with signature `(i32 dst, i32 byte, i32 len) -> i32 dst_out` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "mem_write"`.
- Parity counterpart of `core/memset@0.0.0`.
