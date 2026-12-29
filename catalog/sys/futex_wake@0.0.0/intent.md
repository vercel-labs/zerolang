# sys/futex_wake@0.0.0

## x86_64

## Behavior

Wakes threads blocked in `sys/futex_wait@0.0.0` on the 32-bit word at `uaddr`.

- `count` greater than zero issues one Linux x86-64 `futex(2)` system call with `FUTEX_WAKE` (`__NR_futex = 202`, `op = 1`). The kernel wakes at most `count` threads, in an order the kernel chooses, and returns how many it woke.
- `count = 0` issues no system call and returns 0. The kernel's wake loop dequeues one waiter before it compares the count, so passing zero to `FUTEX_WAKE` wakes one thread and returns 1. The routine refuses to pass that case on, so a caller that asks for no wake-up gets none.
- A positive return is at most `count` and is 0 when no thread was waiting.
- Failures are the kernel's, negated: `-14` (`-EFAULT`) for an address the caller cannot read, `-22` (`-EINVAL`) for an unaligned address or an unknown operation, and `-38` (`-ENOSYS`) where the kernel has no futex support.
- The call does not block. It returns as soon as the kernel has dequeued the waiters.

## Non-goals

- No `FUTEX_REQUEUE` and no `FUTEX_WAKE_BITSET`. Only plain `FUTEX_WAKE`.
- Does not change the word at `uaddr`. The caller sets the word before it wakes a waiter.
- Does not wake threads waiting on a different address, even when `count` exceeds the number of waiters.

## Limits and rulings

- Immutable syscall primitive (`audited_syscall_primitive`). Editing the range inside a program is refused with `immutable-syscall-range`.
- The zero-count branch is the one place the routine departs from a single pass-through call. It exists because `FUTEX_WAKE` with a count of zero wakes one waiter, which would break both the documented no-op and the return bound of at most `count`.
- The termination kind is `os_blocking`, the same kind every audited syscall bundle declares. The wake itself does not block.
- The address must be the one the waiters block on. The contract names the `arena`, `stack` and `scratch` regions because those are the regions a thread that shares the address space can see.

## arm64

Wake up to `count` waiters on the 32-bit futex word at `uaddr` via Linux AArch64 `futex(uaddr, FUTEX_WAKE, count, NULL, NULL, 0)` (`SYS_futex = 98`), returning `0` immediately when `count == 0`.
