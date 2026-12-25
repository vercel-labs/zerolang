# core-arm64/memset@0.0.0

## Behavior

Fills `dst[0 .. len-1]` (`x0`, `x2`) with the low 8 bits of `byte` (`w1[7:0]`) using a verified byte store loop, returning `dst` in `x0`.

## Edge-case rulings

- `len == 0`: performs zero memory writes and returns `dst`.
- High bits of `x1` above bit 7 are masked off (`and w1, w1, #0xff`).
- Bytes outside `dst[0 .. len-1]` are never modified.
- ABI (`zerolang-leaf-arm64-v1`): `x0 = dst`, `w1 = byte`, `x2 = len` -> `x0 = dst`. Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.

## Resource limits

- Code size: 32 bytes (<= 256-byte `zerolang-leaf-arm64-v1` limit).
- Stack depth: 0 bytes.
- Fill length: `0 <= len <= profile.max_copy_bytes` (4096 in v1).
