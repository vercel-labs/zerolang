# sys/open@0.0.0

## Behavior

Issues a single Linux x86-64 `open(2)` system call (`__NR_open = 2`) with `(rdi=pathname, rsi=flags, rdx=mode)` and returns the new file descriptor (`>= 0`) or negated Linux `errno` (`-4095 .. -1`) in `rax`.

## Non-goals

- Does not validate NUL termination of `pathname` in user space; callers must pass a NUL-terminated path.

## Limits and rulings

- Immutable syscall primitive (`audited_syscall_primitive`).
- Schema ruling: `zerolang-contract-v1` currently defines only `syscall:read`, `syscall:write`, `syscall:exit`, and `syscall:mmap_rw`. `sys/open` uses `syscall:write` conservatively because `O_CREAT`/`O_TRUNC` mutate the filesystem, and models the NUL-terminated `pathname` pointer with `span_bytes = const 1`.
