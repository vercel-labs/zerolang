# rng/pcg32_next x86-64 convention

- Parameter: `rdi` = `state` (16 B, align 8).
- Return: `rax` = `value`.
- Clobbers: rax, rcx, rdx, rsi, flags. Preserves: rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
