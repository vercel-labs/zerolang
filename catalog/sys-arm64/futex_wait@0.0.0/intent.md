# Intent: sys-arm64/futex_wait@0.0.0

Wait on a 32-bit futex word at `uaddr` while `*uaddr == expected` via Linux AArch64 `futex(uaddr, FUTEX_WAIT, expected, NULL, NULL, 0)` (`SYS_futex = 98`).
