# core-wasm/memcmp@0.0.0

Compare `a[0..len-1]` and `b[0..len-1]` lexicographically as unsigned bytes, returning `0` if all `len` bytes match or `(i32)a[i] - (i32)b[i]` (in `[-255, 255]`) at the first mismatch.

- Export: `memcmp` with signature `(i32 a, i32 b, i32 len) -> i32 diff` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: accepts any in-bounds spans `[a, a + len)` and `[b, b + len)` anywhere within the 65536-byte linear memory page with `len <= 4096`. If `len > 4096` or either span exceeds `65536` (including 32-bit wrap), fails closed by returning `-256` (outside `[-255, 255]`, never `0`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `core/memcmp@0.0.0`.
