# crypto-arm64/ct_is_zero@0.0.0

## Behavior

Branchless constant-time check whether every byte in secret buffer `[buf, buf + len)` (`x0`, `x1`) is zero, returning `1` if all zero or `0` otherwise while erasing secret scratch registers and flags before `ret`.

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `x0 = buf`, `x1 = len` -> `x0 = 0 | 1`.
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 64 bytes (zerolang-leaf-arm64-v1).
- Stack depth: 0 bytes.
- Parity counterpart of `crypto/ct_is_zero@0.0.0`.
