# core-arm64/span_eq@0.0.0

## Behavior

Tests equality of two byte spans `(a_ptr, a_len)` (`x0`, `x1`) and `(b_ptr, b_len)` (`x2`, `x3`).
Returns `1` in `x0` if `a_len == b_len` and `a_ptr[i] == b_ptr[i]` for all `0 <= i < a_len`, otherwise returns `0`.

## Edge-case rulings

- `a_len != b_len`: returns `0` immediately without reading memory.
- Both lengths `0`: returns `1` without reading memory.
- Stops at the first mismatching byte.
- ABI (`zerolang-leaf-arm64-v1`): `x0 = a_ptr`, `x1 = a_len`, `x2 = b_ptr`, `x3 = b_len` -> `x0 = 0 | 1`. Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.

## Resource limits

- Code size: 68 bytes (<= 256-byte `zerolang-leaf-arm64-v1` limit).
- Stack depth: 0 bytes.
- Span lengths: `0 <= a_len, b_len <= profile.max_input_bytes` (4096 in v1).
