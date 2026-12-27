# buf/htab_u64_init x86-64 convention

- Parameters: `rdi` = `states`, `rsi` = `cap`.
- Return: `rax` = `cleared`.
- Clobbers: rax, rcx, rdx, flags. Preserves: rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
