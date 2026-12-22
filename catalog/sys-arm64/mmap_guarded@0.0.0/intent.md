# Intent: sys-arm64/mmap_guarded@0.0.0

Invoke Linux AArch64 `mmap` (`SYS_mmap = 222`) after rejecting zero length and `PROT_EXEC` (`prot & 4 != 0`) with `-EINVAL` (`-22`) to enforce W^X.
