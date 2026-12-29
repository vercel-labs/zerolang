# arena/reset@0.0.0

## x86_64

## Behavior

Resets the `arena_v1` descriptor at `rdi` by setting `arena->cursor = arena->base`, reclaiming the full backing capacity for subsequent `arena/alloc@0.0.0` calls without unmapping memory. Returns `0` in `rax`.

## Non-goals

- Does not wipe or zero previously allocated backing memory.
- Does not unmap the backing region (use `sys/munmap@0.0.0` to release it).

## Limits and rulings

- Straight-line code (4 instructions, 10 bytes), zero stack usage, clobbers only `rax` and `flags`.
- All 4 instructions decode cleanly under `zerolang`'s `decodeLeaf`, `buildCfg`, and `objdump` dual-decoder cross-check.

## arm64

Resets an `arena_v1` header bump pointer (`cur = base`) and returns `0` (AArch64 parity with `arena/reset`).

- Straight-line, 0 stack bytes, 0 callee-saved registers modified.
