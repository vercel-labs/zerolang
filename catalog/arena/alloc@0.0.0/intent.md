# arena/alloc@0.0.0

## Behavior

Allocates `size` bytes (`rsi`) aligned to `align` (`rdx`) from the `arena_v1` descriptor at `rdi`:

1. Rejects `align == 0` or non-power-of-two `align` (`(align & (align - 1)) != 0`).
2. Rejects an uninitialized/zeroed arena (`arena->cursor == 0`).
3. Computes `aligned = (cursor + (align - 1)) & ~(align - 1)`, rejecting 64-bit carry.
4. Computes `next = aligned + size`, rejecting 64-bit carry and `next > arena->end`.
5. Commits `arena->cursor = next` and returns `aligned` in `rax`.
6. On any rejection: leaves `arena->cursor` unchanged and returns `0` (`NULL`) in `rax`.

## Non-goals

- Does not free individual allocations; reclaim memory with `arena/reset@0.0.0`.
- Does not zero newly allocated bytes.

## Limits and rulings

- Ruling on `size == 0`: succeeds if `aligned <= end`, advancing `cursor` to `aligned` and returning the aligned non-NULL pointer.
- Straight-line code, zero stack usage, clobbers only `rax`, `rcx`, `r8`, and `flags`.
- All 21 instructions decode cleanly under `zerolang`'s `decodeLeaf`, `buildCfg`, and `objdump` dual-decoder cross-check.
