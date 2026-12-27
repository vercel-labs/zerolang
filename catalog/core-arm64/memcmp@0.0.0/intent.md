# core-arm64/memcmp@0.0.0

## Behavior

Compares `a[0 .. len-1]` (`x0`) and `b[0 .. len-1]` (`x1`) lexicographically as unsigned bytes for `len` (`x2`) bytes.
Returns `0` in `x0` if all `len` bytes match, otherwise returns `(int64_t)a[i] - (int64_t)b[i]` at the smallest mismatch index `i`, in `[-255, 255]`.

## Edge-case rulings

- `len == 0`: performs zero memory reads and returns `0`.
- Unsigned byte comparison: `0xff > 0x00`, returning `+255` (not `-1`).
- Stops at the first mismatching byte without reading further.
- ABI (`zerolang-leaf-arm64-v1`): `x0 = a`, `x1 = b`, `x2 = len` -> `x0 = diff`. Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.

## Resource limits

- Code size: 52 bytes (<= 256-byte `zerolang-leaf-arm64-v1` limit).
- Stack depth: 0 bytes.
- Compare length: `0 <= len <= profile.max_input_bytes` (4096 in v1).
