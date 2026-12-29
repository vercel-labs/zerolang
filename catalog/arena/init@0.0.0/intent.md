# arena/init@0.0.0

## x86_64

## Behavior

Initializes a 24-byte `arena_v1` bump-allocator descriptor at `rdi` from a writable backing region `[rsi, rsi + rdx)` (typically obtained from `sys/mmap@0.0.0`):

```text
struct arena_v1 (24 bytes, 8-byte aligned):
  +0  (8B): base    // start address of backing region
  +8  (8B): cursor  // current bump pointer (base <= cursor <= end)
  +16 (8B): end     // exclusive end address (base + capacity)
```

- Rejects `base == 0` (NULL), `base >= -4095` unsigned (an unchecked Linux `mmap` `-errno` return), or 64-bit unsigned overflow of `base + capacity`.
- On rejection: zeroes all three fields (`{0, 0, 0}`) so accidental `arena/alloc` calls return `NULL`, and returns `-22` (`-EINVAL`).
- On success: stores `{base, base, base + capacity}` and returns `0`.

## Non-goals

- Does not call `mmap` itself; ownership of the backing mapping stays with the caller.
- Does not zero the backing memory region.

## Limits and rulings

- Straight-line code, zero stack usage, clobbers only `rax` and `flags`.
- All 18 instructions decode cleanly under `zerolang`'s `decodeLeaf`, `buildCfg`, and `objdump` dual-decoder cross-check.

## arm64

Initializes an `arena_v1` header (`[0]=base`, `[8]=base`, `[16]=base+capacity`) returning `0`, or zeroes all fields and returns `-22` (`-EINVAL`) on null/error-sentinel/wrapping base (AArch64 parity with `arena/init`).

- Straight-line, 0 stack bytes, 0 callee-saved registers modified.
