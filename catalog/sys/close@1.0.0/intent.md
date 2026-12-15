# sys/close@1.0.0

## Behavior

Issues a single Linux x86-64 `close(2)` system call (`__NR_close = 3`) with `rdi = fd` and returns `0` on success or negated Linux `errno` (`-4095 .. -1`, e.g., `-9` for `EBADF`) in `rax`.

## Non-goals

- Never retries `close(2)` on `-EINTR` (on Linux the descriptor is already closed).

## Limits and rulings

- Immutable syscall primitive (`audited_syscall_primitive`).
- Schema ruling: uses `syscall:write` because `SIDE_EFFECT_CLASSES` has no `syscall:close` entry yet.
