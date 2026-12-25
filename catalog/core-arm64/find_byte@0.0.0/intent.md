# core-arm64/find_byte@0.0.0

## Behavior

Searches the byte span `(buf, len)` left to right for the first byte equal to `(uint8_t)needle` (`w2[7:0]`).
Returns the 0-based index `i` (`0 <= i < len`) in `x0` when found, or `len` (`x1`) when not found.

## Edge-case rulings

- Returning `len` on miss (instead of `-1`) keeps the return interval non-negative `[0, len]`
  with `max_param: "x1"`, allowing verified callers to guard `cmp x0, x1; b.hs miss` and
  immediately dereference `[x0, x0]` with static bounds proof.
- `len == 0`: performs zero reads and returns `0` (`== len`).
- Duplicate matches: returns the smallest matching index.
- Any byte value `0x00 .. 0xff` is supported.
- Preserves all GPRs except `x0`.

## Non-goals

- Returning a pointer (use `core/memchr`).
- Multi-byte substring search.

## Resource limits

- Code size: 21 bytes (<= 128-byte v1 range limit).
- Stack depth: 0 bytes.
- Span length: `0 <= len <= profile.max_input_bytes` (4096 in v1).
