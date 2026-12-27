# sort/dedup_u8 x86-64 convention

- Parameters: `rdi` = `buf`, `rsi` = `len`.
- Return: `rax` = `new_len`.
- Clobbers: rax, rcx, rdx, r8, flags. Preserves: rsi, rdi, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
