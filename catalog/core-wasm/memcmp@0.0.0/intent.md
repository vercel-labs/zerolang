# core-wasm/memcmp@0.0.0

Compare `a[0..len-1]` and `b[0..len-1]` lexicographically as unsigned bytes, returning `0` if equal or `a[i] - b[i]` at the first mismatch.

- Export: `memcmp` with signature `(i32 a, i32 b, i32 len) -> i32 diff` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `core/memcmp@0.0.0`.
