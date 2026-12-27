# core-wasm/strnlen_simd128@0.0.0

Bounded NUL-terminated string length of `[buf, buf + max_len)` using 16-byte WebAssembly SIMD128 scans (`v128.load`, `i8x16.eq`, `i8x16.bitmask`, `i32.ctz`) with a scalar tail, returning the index of the first `0x00` byte or `max_len`.

- Export: `strnlen_simd128` with signature `(i32 buf, i32 max_len) -> i32 len` on `wasm32-core` (`zerolang-wasm32-simd-v1`).
- Bounds: Accepts any `max_len <= 4096` with `[buf, buf + max_len)` inside `[0, 65536]`; out-of-range inputs return `max_len` without reading memory.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- WebAssembly SIMD128 counterpart of `core/strnlen_sse2@0.0.0`.
