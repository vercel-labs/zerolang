# codec/csv_needs_quoting x86-64 convention

- Parameters: `rdi` = `buf`, `rsi` = `len`.
- Return: `rax` = `needs_quote`.
- Clobbers: rax, rcx, flags. Preserves: rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
