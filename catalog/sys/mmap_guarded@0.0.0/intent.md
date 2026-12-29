# sys/mmap_guarded@0.0.0

## x86_64

W^X-hardened Linux x86-64 `mmap` wrapper. Refuses zero-length mappings and any `PROT_EXEC` request with `-EINVAL` (`-22`) before invoking `SYS_mmap` (9).

## arm64

Invoke Linux AArch64 `mmap` (`SYS_mmap = 222`) after rejecting zero length and `PROT_EXEC` (`prot & 4 != 0`) with `-EINVAL` (`-22`) to enforce W^X.
