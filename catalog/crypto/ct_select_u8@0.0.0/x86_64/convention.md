# crypto/ct_select_u8 x86-64 convention

- Parameters: `rdi` = `cond`, `rsi` = `a`, `rdx` = `b`.
- Return: `rax` = `selected`.
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
