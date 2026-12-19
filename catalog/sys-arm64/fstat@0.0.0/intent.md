# sys-arm64/fstat@0.0.0

## Behavior

Queries file metadata for open descriptor x0 into struct stat at x1 via Linux aarch64 fstat(2) (__NR_fstat = 80).

## Limits and rulings

- Issues Linux aarch64 `svc #0` with syscall number 80 in `w8`.
- Immutable syscall primitive (`audited_syscall_primitive`).
