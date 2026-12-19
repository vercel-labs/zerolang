# sys-arm64/close@0.0.0

## Behavior

Closes file descriptor x0 via Linux aarch64 close(2) (__NR_close = 57).

## Limits and rulings

- Issues Linux aarch64 `svc #0` with syscall number 57 in `w8`.
- Immutable syscall primitive (`audited_syscall_primitive`).
