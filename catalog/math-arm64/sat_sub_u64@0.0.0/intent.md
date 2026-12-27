# math-arm64/sat_sub_u64@0.0.0

## Behavior

Branchless saturating unsigned 64-bit subtraction `a >= b ? a - b : 0` using AArch64 `subs` and `csel`.

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `x0 = a`, `x1 = b` -> `x0 = diff`.
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 12 bytes (zerolang-leaf-arm64-v1).
- Stack depth: 0 bytes.
- Parity counterpart of `math/sat_sub_u64@0.0.0`.
