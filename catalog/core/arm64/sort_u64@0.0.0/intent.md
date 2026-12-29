# core-arm64/sort_u64@0.0.0

## Behavior

Sorts an array of `count` (`x1`) unsigned 64-bit integers at `arr` (`x0`) in place in ascending unsigned order using zero-stack selection sort.

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `x0 = arr` (readwrite span `count * 8` B, 8-byte aligned), `x1 = count` -> `()`.
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 104 bytes (<= 256-byte `zerolang-leaf-arm64-v1` limit).
- Stack depth: 0 bytes.
- Parity counterpart of `core/sort_u64@0.0.0`.
