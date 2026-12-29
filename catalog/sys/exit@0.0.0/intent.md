# sys/exit@0.0.0

## x86_64

## Behavior

Terminates the calling process via Linux x86-64 `exit_group(2)` (`__NR_exit_group = 231`) with exit status `rdi & 0xff`. Does not return.

## Non-goals

- Does not flush user-space buffers or run `atexit` handlers.

## Limits and rulings

- Ruling: uses `__NR_exit_group` (231) so multi-threaded processes terminate completely and `guest-exec` seccomp policy allows it.
- Trailing `eb f7` (`jmp 0000`) ensures no fallthrough into `0xCC` padding.
- Immutable syscall primitive (`audited_syscall_primitive`).

## arm64

## Behavior

Terminates the calling process via Linux aarch64 exit_group(2) (__NR_exit_group = 94) with exit status x0 & 0xff. Does not return.

## Limits and rulings

- Issues Linux aarch64 `svc #0` with syscall number 94 in `w8`.
- Immutable syscall primitive (`audited_syscall_primitive`).
