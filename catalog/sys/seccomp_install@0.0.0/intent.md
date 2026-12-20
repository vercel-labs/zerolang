# sys/seccomp_install@0.0.0

Hardened Linux x86-64 seccomp-BPF installer. Rejects null `sock_fprog` with `-EINVAL` (`-22`), sets `PR_SET_NO_NEW_PRIVS` via `SYS_prctl` (157), aborts if `prctl` fails, then installs the filter via `SYS_seccomp` (317, `SECCOMP_SET_MODE_FILTER`).
