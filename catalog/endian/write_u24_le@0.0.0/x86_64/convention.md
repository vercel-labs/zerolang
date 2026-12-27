# endian/write_u24_le x86-64 convention

- Parameters: `rdi` = `dst`, `rsi` = `val`.
- Return: `rax` = `status`.
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
