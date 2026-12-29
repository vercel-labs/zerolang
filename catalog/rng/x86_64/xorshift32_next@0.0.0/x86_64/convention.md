# rng/xorshift32_next x86-64 convention

- Parameter: `rdi` = `state` (4 B, align 4).
- Return: `rax` = `value`.
- Clobbers: rax, rcx, flags. Preserves: rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
