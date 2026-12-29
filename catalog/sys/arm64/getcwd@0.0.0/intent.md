# sys-arm64/getcwd@0.0.0

## Behavior

Writes the NUL-terminated current working directory into x0 (length x1) via Linux aarch64 getcwd(2) (__NR_getcwd = 17).

## Limits and rulings

- Issues Linux aarch64 `svc #0` with syscall number 17 in `w8`.
- Immutable syscall primitive (`audited_syscall_primitive`).
