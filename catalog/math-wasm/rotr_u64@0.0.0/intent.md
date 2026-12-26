# math-wasm/rotr_u64@0.0.0

Unsigned 64-bit rotate right of `x` by `k & 63` bits using WebAssembly `i64.rotr`.

- Export: `rotr_u64` with signature `(i64 x, i64 k) -> i64 rotated` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Bounds: Pure scalar routine, no memory accesses.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `math/rotr_u64@0.0.0`.
