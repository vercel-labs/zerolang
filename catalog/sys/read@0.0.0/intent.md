# sys/read@0.0.0

## x86_64

## Behavior

Issues a single Linux x86-64 `read(2)` system call (`__NR_read = 0`) with `(rdi=fd, rsi=buf, rdx=count)` and returns the raw kernel result in `rax`.

- Positive return: number of bytes read (`1 .. count`), which may be fewer than `count` on pipes, sockets, or partial reads.
- Zero return: end-of-file (or `count == 0`).
- Negative return (`-4095 .. -1`): negated Linux `errno` (for example `-9` for `EBADF`, `-4` for `EINTR`, `-11` for `EAGAIN`).

## Non-goals

- Does not retry on `-EINTR` or loop on short reads; callers handle partial reads explicitly.
- Does not set `errno` in thread-local storage.

## Limits and rulings

- Immutable syscall primitive (`audited_syscall_primitive`): editing the vendored range inside a program is refused (`immutable-syscall-range`).
- Uses zero stack bytes and preserves all callee-saved registers plus `rdi`, `rsi`, `rdx`, `r8`, `r9`, `r10`.

## arm64

## Behavior

Reads up to x2 bytes from file descriptor x0 into x1 via Linux aarch64 read(2) (__NR_read = 63).

## Limits and rulings

- Issues Linux aarch64 `svc #0` with syscall number 63 in `w8`.
- Immutable syscall primitive (`audited_syscall_primitive`).
