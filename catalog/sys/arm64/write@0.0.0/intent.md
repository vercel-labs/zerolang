# sys-arm64/write@0.0.0

## Behavior

Writes up to x2 bytes from x1 to file descriptor x0 via Linux aarch64 write(2) (__NR_write = 64).

## Limits and rulings

- Issues Linux aarch64 `svc #0` with syscall number 64 in `w8`.
- Immutable syscall primitive (`audited_syscall_primitive`).
