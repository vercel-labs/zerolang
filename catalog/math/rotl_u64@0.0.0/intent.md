# math/rotl_u64@0.0.0

## x86_64

Rotate unsigned 64-bit `x` left by `k & 63` bits (`zerolang-leaf-v1` shift-or encoding).

## arm64

## Behavior

Unsigned 64-bit rotate left of `x` (`x0`) by `k & 63` (`x1`) bits using AArch64 `neg` and `ror`.

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `x0 = x`, `x1 = k` -> `x0 = rotated`.
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 12 bytes (zerolang-leaf-arm64-v1).
- Stack depth: 0 bytes.
- Parity counterpart of `math/rotl_u64@0.0.0`.

## wasm32

Unsigned 64-bit rotate left of `x` by `k & 63` bits using WebAssembly `i64.rotl`.

- Export: `rotl_u64` with signature `(i64 x, i64 k) -> i64 rotated` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Bounds: Pure scalar routine, no memory accesses.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `math/rotl_u64@0.0.0`.
