# sys/futex_wait@0.0.0

## x86_64

## Behavior

Issues one Linux x86-64 `futex(2)` system call with `FUTEX_WAIT` (`__NR_futex = 202`, `op = 0`) on the 32-bit word at `uaddr`.

- If the word equals `expected`, the caller blocks until another thread calls `sys/futex_wake@0.0.0` on the same address. The timeout is absent (NULL), so the wait has no deadline.
- If the word differs from `expected`, the call returns at once with `-11` (`-EAGAIN`).
- A signal delivered to the blocked thread ends the wait with `-4` (`-EINTR`) when the interrupted call is not restarted. A handler installed with `SA_RESTART` restarts the wait instead, and the caller sees no return until a wake arrives.
- Other failures are `-14` (`-EFAULT`) for an address the caller cannot read, `-22` (`-EINVAL`) for an unaligned address or an unknown operation, and `-38` (`-ENOSYS`) where the kernel has no futex support.

## Non-goals

- No timeout. `r10` is set to 0, the kernel's NULL timeout.
- No retry on `-EINTR` and no spurious-wake loop. The caller checks the word after every return.
- No `FUTEX_WAIT_BITSET`, no priority inheritance, no requeue, no robust list.

## Limits and rulings

- Immutable syscall primitive (`audited_syscall_primitive`). Editing the range inside a program is refused with `immutable-syscall-range`.
- The wait blocks, so the termination kind is `os_blocking`. A thread that waits on a word no other thread wakes never returns.
- The address must be visible to the thread that wakes it. In one address space that is an `arena` or `stack` address, which is why the contract names only those regions.
- The operands are one 32-bit word and one 32-bit expected value. The routine reads `rsi` before it clears the register, so `expected` survives only as the kernel's `val` argument.

## arm64

Wait on a 32-bit futex word at `uaddr` while `*uaddr == expected` via Linux AArch64 `futex(uaddr, FUTEX_WAIT, expected, NULL, NULL, 0)` (`SYS_futex = 98`).
