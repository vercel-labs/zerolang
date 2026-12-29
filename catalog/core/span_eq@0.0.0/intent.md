# core/span_eq@0.0.0

## x86_64

## Behavior

Tests equality of two byte spans `(a_ptr, a_len)` and `(b_ptr, b_len)`.
Returns `1` in `rax` if `a_len == b_len` and `a_ptr[i] == b_ptr[i]` for all `0 <= i < a_len`;
otherwise returns `0`. Rejects mismatched lengths in O(1) before reading any memory, then
compares 8 bytes per iteration followed by a 1-byte tail loop.

## Edge-case rulings

- Different lengths (`a_len != b_len`): returns `0` immediately with zero memory reads.
- Two empty spans (`a_len == 0 && b_len == 0`): returns `1` with zero memory reads.
- Overlapping or identical spans are valid (`disjoint_pairs: []`).
- Unaligned pointers are supported (`align: 1`).
- All four input parameter registers (`rdi`, `rsi`, `rdx`, `rcx`) are preserved.

## Non-goals

- Lexicographic ordering (use `core/memcmp`).
- Constant-time cryptographic equality.

## Resource limits

- Code size: 68 bytes (<= 128-byte v1 range limit).
- Stack depth: 0 bytes.
- Span lengths: `0 <= a_len, b_len <= profile.max_input_bytes` (4096 in v1).

## arm64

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

## wasm32

Return `1` if `(a_ptr, a_len)` and `(b_ptr, b_len)` have equal length and identical bytes, else `0`.

- Export: `span_eq` with signature `(i32 a_ptr, i32 a_len, i32 b_ptr, i32 b_len) -> i32 equal` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: accepts any in-bounds spans `[a_ptr, a_ptr + a_len)` and `[b_ptr, b_ptr + b_len)` anywhere within the 65536-byte linear memory page with `a_len <= 4096`. If lengths differ, `a_len > 4096`, or either span exceeds `65536` (including 32-bit wrap), fails closed by returning `0`.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `core/span_eq@0.0.0`.
