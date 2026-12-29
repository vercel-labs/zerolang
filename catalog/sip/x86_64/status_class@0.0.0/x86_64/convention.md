# sip/status_class x86-64 convention

- ABI: `rdi = code` (`u32`) -> `rax = cls` (`0..6`).
- Clobbers: rax, rdx, flags. Preserves: rcx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
