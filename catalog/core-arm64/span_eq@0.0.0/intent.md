# core-arm64/span_eq@0.0.0

## Behavior

Tests equality of two byte spans `(a_ptr, a_len)` and `(b_ptr, b_len)`.
Returns `1` in `x0` if `a_len == b_len` and `a_ptr[i] == b_ptr[i]` for all `0 <= i < a_len`;
otherwise returns `0`. Rejects mismatched lengths in O(1) before reading any memory, then
compares 8 bytes per iteration followed by a 1-byte tail loop.

## Edge-case rulings

- Different lengths (`a_len != b_len`): returns `0` immediately with zero memory reads.
- Two empty spans (`a_len == 0 && b_len == 0`): returns `1` with zero memory reads.
- Overlapping or identical spans are valid (`disjoint_pairs: []`).
- Unaligned pointers are supported (`align: 1`).
- All four input parameter registers (`x0`, `x1`, `x2`, `x3`) are preserved.

## Non-goals

- Lexicographic ordering (use `core/memcmp`).
- Constant-time cryptographic equality.

## Resource limits

- Code size: 68 bytes (<= 128-byte v1 range limit).
- Stack depth: 0 bytes.
- Span lengths: `0 <= a_len, b_len <= profile.max_input_bytes` (4096 in v1).
