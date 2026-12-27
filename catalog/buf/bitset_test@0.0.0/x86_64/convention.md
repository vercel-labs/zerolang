# buf/bitset_test x86-64 convention

- Parameters: `rdi` = `bits`, `rsi` = `len`, `rdx` = `bit_idx`.
- Return: `rax` = `bit_or_err`.
- Clobbers: rax, rcx, flags. Preserves: rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
