# codec/leb128_encode_u64 x86-64 convention

- Parameters: `rdi` = `dst`, `rsi` = `value`.
- Return: `rax` = `written`.
- Clobbers: rax, rcx, rdx, flags. Preserves: rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
