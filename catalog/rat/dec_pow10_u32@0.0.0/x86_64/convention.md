# rat/dec_pow10_u32 x86-64 convention

- ABI: `rdi = exp` (`u32`) -> `rax = pow10` (`0..1000000000`).
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
