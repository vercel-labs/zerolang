# sys/getdents64@0.0.0

## x86_64

## Behavior

Issues a single Linux x86-64 `getdents64(2)` system call (`__NR_getdents64 = 217`) with `(rdi=fd, rsi=dirp, rdx=count)`.

- Positive return: total bytes of packed `linux_dirent64` records written into `dirp`.
- Zero return: end of directory stream.
- Negative return (`-4095 .. -1`): negated Linux `errno` (`-9` `EBADF`, `-20` `ENOTDIR`, `-22` `EINVAL` when `count` is too small for one record).

## Non-goals

- Does not parse or iterate `linux_dirent64` entries.

## Limits and rulings

- Immutable syscall primitive (`audited_syscall_primitive`).
- Schema ruling: uses `syscall:read` because `SIDE_EFFECT_CLASSES` has no `syscall:getdents64` entry yet.

## arm64

## Behavior

Reads linux_dirent64 records from directory descriptor x0 into x1 (capacity x2) via Linux aarch64 getdents64(2) (__NR_getdents64 = 61).

## Limits and rulings

- Issues Linux aarch64 `svc #0` with syscall number 61 in `w8`.
- Immutable syscall primitive (`audited_syscall_primitive`).
