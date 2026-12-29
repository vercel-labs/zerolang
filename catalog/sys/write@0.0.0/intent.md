# sys/write@0.0.0

## x86_64

## Behavior

Issues a single Linux x86-64 `write(2)` system call (`__NR_write = 1`) with `(rdi=fd, rsi=buf, rdx=count)` and returns the raw kernel result in `rax`.

- Non-negative return (`0 .. count`): number of bytes accepted by the kernel, which may be less than `count` on short writes.
- Negative return (`-4095 .. -1`): negated Linux `errno` (for example `-9` for `EBADF`, `-4` for `EINTR`, `-11` for `EAGAIN`, `-32` for `EPIPE`).

## Non-goals

- Does not loop on short writes or retry `-EINTR`; use `sys/write_all@0.0.0` when full-buffer delivery is required.

## Limits and rulings

- Immutable syscall primitive (`audited_syscall_primitive`).
- Uses zero stack bytes and preserves all argument registers.

## arm64

## Behavior

Writes up to x2 bytes from x1 to file descriptor x0 via Linux aarch64 write(2) (__NR_write = 64).

## Limits and rulings

- Issues Linux aarch64 `svc #0` with syscall number 64 in `w8`.
- Immutable syscall primitive (`audited_syscall_primitive`).
