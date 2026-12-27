# str/ascii_upper x86-64 convention

- Parameters: `rdi` = `dst`, `rsi` = `src`, `rdx` = `len`.
- Return: `rax` = `written`.
- Clobbers: rax, rcx, r8, flags. Preserves: rdx, rsi, rdi, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
