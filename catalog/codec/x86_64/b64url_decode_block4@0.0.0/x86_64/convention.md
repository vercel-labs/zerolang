# codec/b64url_decode_block4 x86-64 convention

- Parameters: `rdi` = `dst`, `rsi` = `src`.
- Return: `rax` = `decoded_or_err`.
- Clobbers: rax, rcx, rdx, r8, flags. Preserves: rsi, rdi, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
