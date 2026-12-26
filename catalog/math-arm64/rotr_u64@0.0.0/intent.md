# math-arm64/rotr_u64@0.0.0

## Behavior

Unsigned 64-bit rotate right of `x` (`x0`) by `k & 63` (`x1`) bits using AArch64 `ror`.

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `x0 = x`, `x1 = k` -> `x0 = rotated`.
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 8 bytes (zerolang-leaf-arm64-v1).
- Stack depth: 0 bytes.
- Parity counterpart of `math/rotr_u64@0.0.0`.
