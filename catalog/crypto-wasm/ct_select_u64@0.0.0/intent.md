# crypto-wasm/ct_select_u64@0.0.0

Branchless constant-time 64-bit conditional selection (`cond != 0 ? a : b`) using WebAssembly `select`.

- Export: `ct_select_u64` with signature `(i64 cond, i64 a, i64 b) -> i64 selected` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Bounds: Pure scalar routine, no memory accesses.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `crypto/ct_select_u64@0.0.0`.
