# log/syslog_pri_facility x86-64 convention

- ABI: `rdi = pri` (`0..191`) -> `rax = facility` (`0..23`).
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
