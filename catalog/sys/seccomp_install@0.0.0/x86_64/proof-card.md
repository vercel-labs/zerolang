# sys/seccomp_install@0.0.0 proof card

Straight-line audited syscall primitive (64 bytes). Null check + `PR_SET_NO_NEW_PRIVS` + `SECCOMP_SET_MODE_FILTER`. Zero stack usage; preserves all callee-saved registers.
