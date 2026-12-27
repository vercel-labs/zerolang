# codec/hex_decode x86-64 convention

- Parameters: `rdi` = `dst`, `rsi` = `src`, `rdx` = `out_len`.
- Return: `rax` = `decoded_or_err`.
- Clobbers: rax, rcx, r8, r9, flags. Preserves: rdx, rsi, rdi, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
