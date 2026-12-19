# sys-arm64/read@0.0.0

## Behavior

Reads up to x2 bytes from file descriptor x0 into x1 via Linux aarch64 read(2) (__NR_read = 63).

## Limits and rulings

- Issues Linux aarch64 `svc #0` with syscall number 63 in `w8`.
- Immutable syscall primitive (`audited_syscall_primitive`).
