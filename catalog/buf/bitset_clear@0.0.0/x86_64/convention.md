# buf/bitset_clear x86-64 convention

- Parameters: `rdi` = `bits`, `rsi` = `len`, `rdx` = `bit_idx`.
- Return: `rax` = `status`.
- Clobbers: rax, rcx, r8, r9, flags. Preserves: rdx, rsi, rdi, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
