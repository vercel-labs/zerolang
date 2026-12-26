# core-arm64/fnv1a_64@0.0.0

## Behavior

Computes the seeded 64-bit FNV-1a hash (`prime = 0x00000100000001b3`) over `buf[0 .. len-1]` (`x0`, `x1`) starting from `seed` (`x2`), returning the 64-bit hash in `x0`.

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `x0 = buf`, `x1 = len`, `x2 = seed` -> `x0 = hash`.
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 52 bytes (<= 256-byte `zerolang-leaf-arm64-v1` limit).
- Stack depth: 0 bytes.
- Parity counterpart of `core/fnv1a_64@0.0.0`.
