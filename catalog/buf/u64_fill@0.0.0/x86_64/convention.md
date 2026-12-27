# buf/u64_fill x86-64 convention

- Parameters: `rdi` = `arr`, `rsi` = `len`, `rdx` = `val`.
- Return: `rax` = `written`.
- Clobbers: rax, rcx, flags. Preserves: rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
