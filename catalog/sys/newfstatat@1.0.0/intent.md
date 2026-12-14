# sys/newfstatat@1.0.0

## Behavior

Issues a single Linux x86-64 `newfstatat(2)` system call (`__NR_newfstatat = 262`). Moves `rcx` (`flags`, e.g., `0` or `AT_SYMLINK_NOFOLLOW`) into `r10`, loads `eax = 262`, invokes `syscall`, and writes the 144-byte `struct stat` into `rdx` (`statbuf`).

- Returns `0` on success, or negated Linux `errno` (`-4095 .. -1`, e.g., `-2` `ENOENT`, `-9` `EBADF`, `-22` `EINVAL`).

## Non-goals

- Does not resolve paths in user space.

## Limits and rulings

- Immutable syscall primitive (`audited_syscall_primitive`).
- Schema ruling: uses `syscall:read` (no `syscall:newfstatat` in `SIDE_EFFECT_CLASSES` yet) and `span_bytes = const 1` for the NUL-terminated `pathname`.
