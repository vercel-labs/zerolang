# rng/lcg64_mmix x86-64 convention

- Parameter: `rdi` = `state` (8 B, align 8).
- Return: `rax` = `value`.
- Clobbers: rax, rcx, rdx, flags. Preserves: rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
