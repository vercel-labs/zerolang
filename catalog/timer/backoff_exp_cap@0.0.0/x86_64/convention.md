# timer/backoff_exp_cap x86-64 convention

- ABI: `rdi = base`, `rsi = attempt`, `rdx = cap` (`u32`) -> `rax = delay` (`u32`).
- Clobbers: rax, rcx, rdx, flags. Preserves: rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
