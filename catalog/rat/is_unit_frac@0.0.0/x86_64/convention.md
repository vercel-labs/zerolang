# rat/is_unit_frac x86-64 convention

- ABI: `rdi = n`, `rsi = d` (`u64`) -> `rax = unit` (`0 | 1`).
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
