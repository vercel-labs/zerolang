# core/find_byte@1.0.0

## Behavior

Searches the byte span `(buf, len)` left to right for the first byte equal to `(uint8_t)needle` (`dl`).
Returns the 0-based index `i` (`0 <= i < len`) in `rax` when found, or `len` (`rsi`) when not found.

## Edge-case rulings

- Returning `len` on miss (instead of `-1`) keeps the return interval non-negative `[0, len]`
  with `max_param: "rsi"`, allowing verified callers to guard `cmp rax, rsi; jae miss` and
  immediately dereference `[rdi + rax]` with static bounds proof.
- `len == 0`: performs zero reads and returns `0` (`== len`).
- Duplicate matches: returns the smallest matching index.
- Any byte value `0x00 .. 0xff` is supported.
- Preserves all GPRs except `rax`.

## Non-goals

- Returning a pointer (use `core/memchr`).
- Multi-byte substring search.

## Resource limits

- Code size: 21 bytes (<= 128-byte v1 range limit).
- Stack depth: 0 bytes.
- Span length: `0 <= len <= profile.max_input_bytes` (4096 in v1).
