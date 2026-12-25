# core-arm64/memcmp@0.0.0

## Behavior

Compares `a[0 .. len-1]` and `b[0 .. len-1]` lexicographically as unsigned bytes.
Returns `0` if all `len` bytes match; otherwise returns `(int64_t)a[i] - (int64_t)b[i]`
(in `[-255, 255]`) at the smallest index `i` where `a[i] != b[i]`.
Skips matching 8-byte chunks in bulk, then drops to a 1-byte loop on the first differing
chunk or final tail to locate the exact first differing byte.

## Edge-case rulings

- `len == 0`: performs zero reads and returns `0`.
- Unsigned byte ordering: `0x80 > 0x7f` (returns `+1`), `0x00 - 0xff == -255`, `0xff - 0x00 == +255`.
- Identical or overlapping pointers `a` and `b` are valid (`disjoint_pairs: []`).
- Unaligned pointers are supported (`align: 1`).
- Input parameter registers (`x0`, `x1`, `x2`) are preserved.

## Non-goals

- Constant-time cryptographic comparison (short-circuits on first mismatch).
- SIMD or `repe cmpsb` encodings.

## Resource limits

- Code size: 60 bytes (<= 128-byte v1 range limit).
- Stack depth: 0 bytes.
- Compare length: `0 <= len <= profile.max_input_bytes` (4096 in v1).
