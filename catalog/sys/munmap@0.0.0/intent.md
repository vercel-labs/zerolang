# sys/munmap@0.0.0

## x86_64

## Behavior

Issues a single Linux x86-64 `munmap(2)` system call (`__NR_munmap = 11`) with `(rdi=addr, rsi=length)` and returns `0` on success or negated Linux `errno` (`-4095 .. -1`, e.g., `-22` `EINVAL` for unaligned `addr` or `length == 0`) in `rax`.

## Non-goals

- Does not track outstanding mappings or poison freed arenas.

## Limits and rulings

- Immutable syscall primitive (`audited_syscall_primitive`).
- Schema ruling: uses `syscall:mmap_rw` (no `syscall:munmap` in `SIDE_EFFECT_CLASSES` yet) and `align = 64` (the maximum power-of-two alignment supported by `zerolang-contract-v1`, while Linux requires 4096-byte page alignment).

## arm64

## Behavior

Unmaps memory range [x0, x0 + x1) via Linux aarch64 munmap(2) (__NR_munmap = 215).

## Limits and rulings

- Issues Linux aarch64 `svc #0` with syscall number 215 in `w8`.
- Immutable syscall primitive (`audited_syscall_primitive`).
