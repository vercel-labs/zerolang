# crypto/ct_min_u64 x86-64 convention

- Parameters: `rdi` = `a`, `rsi` = `b`.
- Return: `rax` = `min_val`.
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
