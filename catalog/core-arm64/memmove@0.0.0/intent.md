# core-arm64/memmove@0.0.0

## Behavior

Copies `len` (`x2`) bytes from `src[0 .. len-1]` (`x1`) into `dst[0 .. len-1]` (`x0`) as if through a temporary buffer, returning `dst` in `x0`.
Overlapping source and destination spans are handled safely by choosing forward byte copy when `dst < src` and backward byte copy when `dst > src`.

## Edge-case rulings

- `len == 0` or `dst == src`: returns `dst` immediately with zero memory accesses.
- `dst < src`: copies forward from index `0` up to `len - 1`, never overwriting unread source bytes.
- `dst > src`: copies backward from index `len - 1` down to `0`, never overwriting unread source bytes.
- Bytes outside `dst[0 .. len-1]` are never modified.
- ABI (`zerolang-leaf-arm64-v1`): `x0 = dst`, `x1 = src`, `x2 = len` -> `x0 = dst`. Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.

## Resource limits

- Code size: 80 bytes (<= 256-byte `zerolang-leaf-arm64-v1` limit).
- Stack depth: 0 bytes.
- Copy length: `0 <= len <= profile.max_copy_bytes` (4096 in v1).
