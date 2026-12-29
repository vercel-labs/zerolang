# sys/getcwd@0.0.0

## x86_64

## Behavior

Issues a single Linux x86-64 `getcwd(2)` system call (`__NR_getcwd = 79`) with `(rdi=buf, rsi=size)`.

- Positive return: number of bytes written into `buf`, including the trailing NUL byte.
- Negative return (`-4095 .. -1`): negated Linux `errno` (for example `-34` `ERANGE` when `size` is too small, `-22` `EINVAL` when `size == 0`, `-14` `EFAULT` on invalid buffer).

## Non-goals

- Does not dynamically allocate a buffer like glibc `getcwd(NULL, 0)`.

## Limits and rulings

- Immutable syscall primitive (`audited_syscall_primitive`).
- Schema ruling: uses `syscall:read` because `SIDE_EFFECT_CLASSES` has no `syscall:getcwd` entry yet.

## arm64

## Behavior

Writes the NUL-terminated current working directory into x0 (length x1) via Linux aarch64 getcwd(2) (__NR_getcwd = 17).

## Limits and rulings

- Issues Linux aarch64 `svc #0` with syscall number 17 in `w8`.
- Immutable syscall primitive (`audited_syscall_primitive`).
