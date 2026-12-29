# Intent: sys-arm64/seccomp_install@0.0.0

Reject a null `sock_fprog` pointer with `-EINVAL` (`-22`), set `PR_SET_NO_NEW_PRIVS` via `prctl` (`SYS_prctl = 167`), and install the BPF filter via `seccomp(SECCOMP_SET_MODE_FILTER, 0, fprog)` (`SYS_seccomp = 277`).
