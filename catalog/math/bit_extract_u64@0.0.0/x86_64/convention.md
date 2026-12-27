# math/bit_extract_u64 x86-64 convention

- Parameters: `rdi` = `x`, `rsi` = `start`, `rdx` = `width`.
- Return: `rax` = `bits`.
- Clobbers: rax, rcx, r8, flags. Preserves: rdx, rsi, rdi, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
