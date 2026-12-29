# sys/seccomp_install@0.0.0

## x86_64

Hardened Linux x86-64 seccomp-BPF installer. Rejects null `sock_fprog` with `-EINVAL` (`-22`), sets `PR_SET_NO_NEW_PRIVS` via `SYS_prctl` (157), aborts if `prctl` fails, then installs the filter via `SYS_seccomp` (317, `SECCOMP_SET_MODE_FILTER`).

## arm64

Reject a null `sock_fprog` pointer with `-EINVAL` (`-22`), set `PR_SET_NO_NEW_PRIVS` via `prctl` (`SYS_prctl = 167`), and install the BPF filter via `seccomp(SECCOMP_SET_MODE_FILTER, 0, fprog)` (`SYS_seccomp = 277`).
