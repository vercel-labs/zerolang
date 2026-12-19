# sys-arm64/newfstatat@0.0.0

## Behavior

Queries file metadata relative to dirfd x0 into struct stat at x2 via Linux aarch64 newfstatat(2) (__NR_newfstatat = 79).

## Limits and rulings

- Issues Linux aarch64 `svc #0` with syscall number 79 in `w8`.
- Immutable syscall primitive (`audited_syscall_primitive`).
