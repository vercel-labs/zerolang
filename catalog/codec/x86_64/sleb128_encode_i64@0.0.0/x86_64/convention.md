# codec/sleb128_encode_i64 x86-64 convention

- Parameters: `rdi` = `dst`, `rsi` = `value`.
- Return: `rax` = `written`.
- Clobbers: rax, rcx, rdx, r8, flags. Preserves: rsi, rdi, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
