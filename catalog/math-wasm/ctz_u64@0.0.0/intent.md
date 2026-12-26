# math-wasm/ctz_u64@0.0.0

Count trailing zero bits (`0..64`) of unsigned 64-bit `x`, returning `64` for `x == 0`, using WebAssembly `i64.ctz`.

- Export: `ctz_u64` with signature `(i64 x) -> i64 count` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Bounds: Pure scalar routine, no memory accesses.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `math/ctz_u64@0.0.0`.
