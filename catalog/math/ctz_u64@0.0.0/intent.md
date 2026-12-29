# math/ctz_u64@0.0.0

## x86_64

Count trailing zero bits in unsigned 64-bit `x` (`0..64`, returning `64` when `x == 0`), portable across all x86-64 CPUs without `tzcnt`/`bsf`.

## arm64

## Behavior

Count trailing zero bits (`0..64`) of unsigned 64-bit `x` (`x0`), returning `64` for `x == 0`, using AArch64 `rbit` and `clz`.

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `x0 = x` -> `x0 = count (0..64)`.
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 116 bytes (zerolang-leaf-arm64-v1).
- Stack depth: 0 bytes.
- Parity counterpart of `math/ctz_u64@0.0.0`.

## wasm32

Count trailing zero bits (`0..64`) of unsigned 64-bit `x`, returning `64` for `x == 0`, using WebAssembly `i64.ctz`.

- Export: `ctz_u64` with signature `(i64 x) -> i64 count` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Bounds: Pure scalar routine, no memory accesses.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `math/ctz_u64@0.0.0`.
