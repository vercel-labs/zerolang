# sort/reverse_u8 x86-64 convention

- Parameters: `rdi` = `buf`, `rsi` = `len`.
- Return: `rax` = `len_out`.
- Clobbers: rax, rcx, rdx, r8, r9, flags. Preserves: rsi, rdi, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
