# core-wasm/memchr_simd128@0.0.0

Find the first occurrence of byte `needle` in `[buf, buf + len)` using 16-byte WebAssembly SIMD128 scans (`v128.load`, `i8x16.splat`, `i8x16.eq`, `i8x16.bitmask`, `i32.ctz`) with a scalar tail, returning its 0-based index or `len` if absent.

- Export: `memchr_simd128` with signature `(i32 buf, i32 len, i32 needle) -> i32 index` on `wasm32-core` (`zerolang-wasm32-simd-v1`).
- Bounds: Accepts any `len <= 4096` with `[buf, buf + len)` inside `[0, 65536]`; out-of-range inputs return fail-closed without reading memory.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- WebAssembly SIMD128 counterpart of `core/memchr_sse2@0.0.0`.
