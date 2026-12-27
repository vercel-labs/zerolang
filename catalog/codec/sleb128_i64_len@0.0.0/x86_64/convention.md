# codec/sleb128_i64_len x86-64 convention

- Parameters: `rdi` = `value`.
- Return: `rax` = `byte_len`.
- Clobbers: rax, rcx, rdx, flags. Preserves: rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
