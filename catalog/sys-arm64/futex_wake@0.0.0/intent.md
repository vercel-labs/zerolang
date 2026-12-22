# Intent: sys-arm64/futex_wake@0.0.0

Wake up to `count` waiters on the 32-bit futex word at `uaddr` via Linux AArch64 `futex(uaddr, FUTEX_WAKE, count, NULL, NULL, 0)` (`SYS_futex = 98`), returning `0` immediately when `count == 0`.
