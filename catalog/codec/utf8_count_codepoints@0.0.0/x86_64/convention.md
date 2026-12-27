# codec/utf8_count_codepoints x86-64 convention

- Parameters: `rdi` = `buf`, `rsi` = `len`.
- Return: `rax` = `count`.
- Clobbers: rax, rcx, rdx, flags. Preserves: rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
