# sys/fstat@0.0.0

## x86_64

## Behavior

Issues a single Linux x86-64 `fstat(2)` system call (`__NR_fstat = 5`) with `(rdi=fd, rsi=statbuf)` and populates the 144-byte `struct stat` at `statbuf`.

- Returns `0` on success, or negated Linux `errno` (`-4095 .. -1`, e.g., `-9` `EBADF`, `-14` `EFAULT`) in `rax`.

## Non-goals

- Does not translate `struct stat` fields.

## Limits and rulings

- Immutable syscall primitive (`audited_syscall_primitive`).
- Schema ruling: uses `syscall:read` because `SIDE_EFFECT_CLASSES` has no `syscall:fstat` entry yet.

## arm64

## Behavior

Queries file metadata for open descriptor x0 into struct stat at x1 via Linux aarch64 fstat(2) (__NR_fstat = 80).

## Limits and rulings

- Issues Linux aarch64 `svc #0` with syscall number 80 in `w8`.
- Immutable syscall primitive (`audited_syscall_primitive`).
