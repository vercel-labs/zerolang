# crypto-arm64/ct_select_u64@0.0.0

## Behavior

Branchless constant-time 64-bit conditional selection (`cond != 0 ? a : b`) using AArch64 `csel`, erasing secret inputs and flags before `ret`.

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `x0 = cond`, `x1 = a`, `x2 = b` -> `x0 = selected`.
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 24 bytes (zerolang-leaf-arm64-v1).
- Stack depth: 0 bytes.
- Parity counterpart of `crypto/ct_select_u64@0.0.0`.
