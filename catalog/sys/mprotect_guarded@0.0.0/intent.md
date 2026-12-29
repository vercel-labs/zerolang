# sys/mprotect_guarded@0.0.0

## x86_64

W^X-hardened Linux x86-64 `mprotect` wrapper. Enforces non-zero length, 4 KiB page alignment, valid `PROT_*` mask, and denies simultaneous `PROT_WRITE | PROT_EXEC` with `-EINVAL` (`-22`) before invoking `SYS_mprotect` (10).

## arm64

Invoke Linux AArch64 `mprotect` (`SYS_mprotect = 226`) after rejecting zero length, non-page-aligned address, unknown protection bits, or `PROT_WRITE | PROT_EXEC` (W^X) with `-EINVAL` (`-22`).
