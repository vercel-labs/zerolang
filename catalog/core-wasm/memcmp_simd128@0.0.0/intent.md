# core-wasm/memcmp_simd128@0.0.0

Lexicographically compare `[a, a + len)` and `[b, b + len)` using 16-byte WebAssembly SIMD128 `i8x16.ne` + `i8x16.bitmask` + `i32.ctz` with a scalar tail, returning `0` if equal, `(u8)a[i] - (u8)b[i]` at the first mismatch, or `-256` on out-of-range inputs.

- Export: `memcmp_simd128` with signature `(i32 a, i32 b, i32 len) -> i32 diff` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: Accepts any `len <= 4096` with `[a, a + len)` and `[b, b + len)` inside `[0, 65536]`. Out-of-range inputs fail closed with `-256` (never `0`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- WebAssembly SIMD128 counterpart of `core/memcmp_sse2@0.0.0`.
