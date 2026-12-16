# sys/futex_wake@0.0.0

## Behavior

Issues one Linux x86-64 `futex(2)` system call with `FUTEX_WAKE` (`__NR_futex = 202`, `op = 1`) on the 32-bit word at `uaddr`.

- The kernel wakes at most `count` threads blocked in `sys/futex_wait@0.0.0` on the same address. The order is the kernel's, not the caller's.
- The return value is the number of threads woken, in the range `0 .. count`. Zero means no thread was waiting.
- `count = 0` wakes nobody and returns 0.
- Failures are `-14` (`-EFAULT`) for an address the caller cannot read, `-22` (`-EINVAL`) for an unaligned address or an unknown operation, and `-38` (`-ENOSYS`) where the kernel has no futex support.
- The call does not block. It returns as soon as the kernel has dequeued the waiters.

## Non-goals

- No `FUTEX_REQUEUE` and no `FUTEX_WAKE_BITSET`. Only plain `FUTEX_WAKE`.
- Does not change the word at `uaddr`. The caller sets the word before it wakes a waiter.
- Does not wake threads waiting on a different address, even when `count` exceeds the number of waiters.

## Limits and rulings

- Immutable syscall primitive (`audited_syscall_primitive`). Editing the range inside a program is refused with `immutable-syscall-range`.
- The termination kind is `os_blocking`, the same kind every audited syscall bundle declares. The wake itself does not block.
- The address must be the one the waiters block on. The contract names the `arena`, `stack` and `scratch` regions because those are the regions a thread that shares the address space can see.
