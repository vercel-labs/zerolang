# sys-arm64/exit@0.0.0

## Behavior

Terminates the calling process via Linux aarch64 exit_group(2) (__NR_exit_group = 94) with exit status x0 & 0xff. Does not return.

## Limits and rulings

- Issues Linux aarch64 `svc #0` with syscall number 94 in `w8`.
- Immutable syscall primitive (`audited_syscall_primitive`).
