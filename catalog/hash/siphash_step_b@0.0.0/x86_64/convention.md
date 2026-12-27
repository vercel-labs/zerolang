# hash/siphash_step_b x86-64 convention

- Parameters: `rdi` = `state`.
- Return: `rax` = `status`.
- Clobbers: rax, rcx, rdx, rsi, r8, flags. Preserves: rdi, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
