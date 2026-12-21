# sys/mprotect_guarded@0.0.0

W^X-hardened Linux x86-64 `mprotect` wrapper. Enforces non-zero length, 4 KiB page alignment, valid `PROT_*` mask, and denies simultaneous `PROT_WRITE | PROT_EXEC` with `-EINVAL` (`-22`) before invoking `SYS_mprotect` (10).
