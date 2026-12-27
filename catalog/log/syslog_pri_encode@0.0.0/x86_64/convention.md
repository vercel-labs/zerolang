# log/syslog_pri_encode x86-64 convention

- ABI: `rdi = facility` (`0..23`), `rsi = severity` (`0..7`) -> `rax = pri` (`0..191`).
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
