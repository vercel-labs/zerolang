# core-arm64/memcpy@0.0.0

## Behavior

Copies `len` (`x2`) bytes from `src[0 .. len-1]` (`x1`) into `dst[0 .. len-1]` (`x0`) using a verified byte copy loop, returning `dst` in `x0`.

## Edge-case rulings

- `dst` and `src` must be disjoint per `contract.json` (`memory.disjoint_pairs`); use `core-arm64/memmove` for overlapping spans.
- `len == 0`: performs zero memory accesses and returns `dst`.
- Bytes outside `dst[0 .. len-1]` are never modified.
- ABI (`zerolang-leaf-arm64-v1`): `x0 = dst`, `x1 = src`, `x2 = len` -> `x0 = dst`. Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.

## Resource limits

- Code size: 32 bytes (<= 256-byte `zerolang-leaf-arm64-v1` limit).
- Stack depth: 0 bytes.
- Copy length: `0 <= len <= profile.max_copy_bytes` (4096 in v1).
