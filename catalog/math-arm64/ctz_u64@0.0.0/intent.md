# math-arm64/ctz_u64@0.0.0

## Behavior

Count trailing zero bits (`0..64`) of unsigned 64-bit `x` (`x0`), returning `64` for `x == 0`, using AArch64 `rbit` and `clz`.

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `x0 = x` -> `x0 = count (0..64)`.
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 116 bytes (zerolang-leaf-arm64-v1).
- Stack depth: 0 bytes.
- Parity counterpart of `math/ctz_u64@0.0.0`.
