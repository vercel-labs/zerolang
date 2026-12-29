# math/sat_sub_u64@0.0.0

## x86_64

Compute saturating unsigned 64-bit subtraction `a >= b ? a - b : 0`.

## arm64

## Behavior

Branchless saturating unsigned 64-bit subtraction `a >= b ? a - b : 0` using AArch64 `subs` and `csel`.

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `x0 = a`, `x1 = b` -> `x0 = diff`.
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 12 bytes (zerolang-leaf-arm64-v1).
- Stack depth: 0 bytes.
- Parity counterpart of `math/sat_sub_u64@0.0.0`.

## wasm32

Branchless saturating unsigned 64-bit subtraction `a >= b ? a - b : 0` using WebAssembly `select`.

- Export: `sat_sub_u64` with signature `(i64 a, i64 b) -> i64 diff` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Bounds: Pure scalar routine, no memory accesses.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `math/sat_sub_u64@0.0.0`.
