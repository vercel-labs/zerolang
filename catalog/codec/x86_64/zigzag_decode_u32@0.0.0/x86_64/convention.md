# codec/zigzag_decode_u32 x86-64 convention

- Parameter: `rdi` = `u`.
- Return: `rax` = `decoded`.
- Clobbers: rax, rcx, rdx, flags. Preserves: rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
