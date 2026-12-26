# core-wasm/memcpy@0.0.0

Copy `len` bytes from disjoint `src` to `dst` in linear memory and return `dst`.

- Export: `memcpy` with signature `(i32 dst, i32 src, i32 len) -> i32 dst_out` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: accepts any disjoint in-bounds spans `[dst, dst + len)` and `[src, src + len)` anywhere within the 65536-byte linear memory page with `len <= 4096`. If `len > 4096` or either span exceeds `65536` (including 32-bit wrap), performs zero writes and returns `0`.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "mem_write"`.
- Parity counterpart of `core/memcpy@0.0.0`.
