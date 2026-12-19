# sys-arm64/munmap@0.0.0

## Behavior

Unmaps memory range [x0, x0 + x1) via Linux aarch64 munmap(2) (__NR_munmap = 215).

## Limits and rulings

- Issues Linux aarch64 `svc #0` with syscall number 215 in `w8`.
- Immutable syscall primitive (`audited_syscall_primitive`).
