# str/split_byte x86-64 convention

- Parameters: `rdi` = `buf`, `rsi` = `len`, `rdx` = `delim`.
- Return: `rax` = `prefix_len`.
- Clobbers: rax, rcx, r8, flags. Preserves: rdx, rsi, rdi, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
