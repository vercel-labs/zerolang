# sys/mmap_guarded@0.0.0

W^X-hardened Linux x86-64 `mmap` wrapper. Refuses zero-length mappings and any `PROT_EXEC` request with `-EINVAL` (`-22`) before invoking `SYS_mmap` (9).
