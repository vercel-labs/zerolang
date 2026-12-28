# rat/cmp_u32 x86-64 convention

- ABI: `rdi=n1, rsi=d1, rdx=n2, rcx=d2` (`u32`) -> `rax = ord` (`0..3`).
- Clobbers: rax, rcx, rdx, rsi, flags. Preserves: rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
