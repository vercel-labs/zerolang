# crypto/sha256_ch x86-64 convention

- Parameters: `rdi` = `e`, `rsi` = `f`, `rdx` = `g`.
- Return: `rax` = `result`.
- Clobbers: rax, rcx, flags. Preserves: rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
