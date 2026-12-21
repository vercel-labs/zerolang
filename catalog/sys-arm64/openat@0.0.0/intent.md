# sys-arm64/openat@0.0.0

## Behavior

Opens a path relative to dirfd x0 via Linux aarch64 openat(2) (__NR_openat = 56).

## Limits and rulings

- Issues Linux aarch64 `svc #0` with syscall number 56 in `w8`.
- Immutable syscall primitive (`audited_syscall_primitive`).
