# sys/openat@1.0.0

## Behavior

Issues a single Linux x86-64 `openat(2)` system call (`__NR_openat = 257`). Moves the System V 4th parameter (`rcx = mode`) into `r10`, loads `eax = 257`, invokes `syscall`, and returns the opened file descriptor (`>= 0`) or negated Linux `errno` (`-4095 .. -1`) in `rax`.

- Supports `AT_FDCWD` (`-100`) as well as any open directory file descriptor in `rdi`.

## Non-goals

- Does not inspect or canonicalize relative paths.

## Limits and rulings

- Immutable syscall primitive (`audited_syscall_primitive`).
- Schema ruling: uses `syscall:write` (no `syscall:openat` in `SIDE_EFFECT_CLASSES` yet) and `span_bytes = const 1` for the NUL-terminated `pathname`.
