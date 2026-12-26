# core-wasm/memeq_simd128@0.0.0

Test bytewise equality of `[a, a + len)` and `[b, b + len)` using 16-byte WebAssembly SIMD128 `i8x16.ne` + `v128.any_true` with a scalar tail, returning `1` if equal or `0` otherwise.

- Export: `memeq_simd128` with signature `(i32 a, i32 b, i32 len) -> i32 equal` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: Accepts any `len <= 4096` with `[a, a + len)` and `[b, b + len)` inside `[0, 65536]`. Out-of-range inputs fail closed with `0`.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- WebAssembly SIMD128 counterpart of `core/memcmp_sse2@0.0.0`.
