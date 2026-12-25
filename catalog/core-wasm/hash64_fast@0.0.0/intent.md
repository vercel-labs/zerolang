# core-wasm/hash64_fast@0.0.0

Computes the MurmurHash64A-family 64-bit seeded hash (`M = 0xc6a4a7935bd1e995`, `R = 47`) over `[buf, buf + len)` starting from `seed`.

- Export: `hash64_fast` with signature `(i32 buf, i32 len, i64 seed) -> i64 hash` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: Accepts any in-bounds `[buf, buf + len)` within the 65536-byte linear memory page with `len <= 4096`. If `len > 4096` or `buf + len > 65536` (including wrap), returns `0` without reading out of bounds.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `core/hash64_fast@0.0.0`.
