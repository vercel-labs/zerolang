# math-wasm/sat_sub_u64@0.0.0

Branchless saturating unsigned 64-bit subtraction `a >= b ? a - b : 0` using WebAssembly `select`.

- Export: `sat_sub_u64` with signature `(i64 a, i64 b) -> i64 diff` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Bounds: Pure scalar routine, no memory accesses.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `math/sat_sub_u64@0.0.0`.
