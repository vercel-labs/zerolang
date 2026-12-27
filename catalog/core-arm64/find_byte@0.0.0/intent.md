# core-arm64/find_byte@0.0.0

## Behavior

Searches the byte span `(buf, len)` (`x0`, `x1`) left to right for the first byte equal to `(uint8_t)needle` (`w2[7:0]`).
Returns the 0-based index `i` (`0 <= i < len`) in `x0` when found, or `len` (`x1`) when not found.

## Edge-case rulings

- Returning `len` on miss keeps the return interval non-negative `[0, len]` with `max_param: "x1"`, allowing verified callers to guard `cmp x0, x1; b.hs miss` and dereference `[x0, x2]` with static bounds proof.
- `len == 0`: performs zero reads and returns `0` (`== len`).
- Duplicate matches: returns the smallest matching index.
- Any byte value `0x00..0xff` is supported.
- ABI (`zerolang-leaf-arm64-v1`): `x0 = buf`, `x1 = len`, `w2 = needle` -> `x0 = index`. Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.

## Resource limits

- Code size: 52 bytes (<= 256-byte `zerolang-leaf-arm64-v1` limit).
- Stack depth: 0 bytes.
- Span length: `0 <= len <= profile.max_input_bytes` (4096 in v1).
