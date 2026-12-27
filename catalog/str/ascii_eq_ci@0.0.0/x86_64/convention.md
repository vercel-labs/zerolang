# str/ascii_eq_ci x86-64 convention

- Parameters: `rdi` = `a`, `rsi` = `b`, `rdx` = `len`.
- Return: `rax` = `equal`.
- Clobbers: rax, rcx, r8, r9, flags. Preserves: rdx, rsi, rdi, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
