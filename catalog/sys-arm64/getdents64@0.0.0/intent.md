# sys-arm64/getdents64@0.0.0

## Behavior

Reads linux_dirent64 records from directory descriptor x0 into x1 (capacity x2) via Linux aarch64 getdents64(2) (__NR_getdents64 = 61).

## Limits and rulings

- Issues Linux aarch64 `svc #0` with syscall number 61 in `w8`.
- Immutable syscall primitive (`audited_syscall_primitive`).
