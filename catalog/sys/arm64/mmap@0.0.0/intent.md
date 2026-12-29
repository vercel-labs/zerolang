# sys-arm64/mmap@0.0.0

## Behavior

Maps memory via Linux aarch64 mmap(2) (__NR_mmap = 222) with non-executable protection.

## Limits and rulings

- Issues Linux aarch64 `svc #0` with syscall number 222 in `w8`.
- Immutable syscall primitive (`audited_syscall_primitive`).
