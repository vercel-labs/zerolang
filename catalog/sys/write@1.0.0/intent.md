# sys/write@1.0.0

## Behavior

Issues a single Linux x86-64 `write(2)` system call (`__NR_write = 1`) with `(rdi=fd, rsi=buf, rdx=count)` and returns the raw kernel result in `rax`.

- Non-negative return (`0 .. count`): number of bytes accepted by the kernel, which may be less than `count` on short writes.
- Negative return (`-4095 .. -1`): negated Linux `errno` (for example `-9` for `EBADF`, `-4` for `EINTR`, `-11` for `EAGAIN`, `-32` for `EPIPE`).

## Non-goals

- Does not loop on short writes or retry `-EINTR`; use `sys/write_all@1.0.0` when full-buffer delivery is required.

## Limits and rulings

- Immutable syscall primitive (`audited_syscall_primitive`).
- Uses zero stack bytes and preserves all argument registers.
