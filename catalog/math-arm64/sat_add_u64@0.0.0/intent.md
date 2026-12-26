# math-arm64/sat_add_u64@0.0.0

## Behavior

Branchless saturating unsigned 64-bit addition `min(a + b, 2^64 - 1)` using AArch64 `adds` and `csel`.

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `x0 = a`, `x1 = b` -> `x0 = sum`.
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 16 bytes (zerolang-leaf-arm64-v1).
- Stack depth: 0 bytes.
- Parity counterpart of `math/sat_add_u64@0.0.0`.
