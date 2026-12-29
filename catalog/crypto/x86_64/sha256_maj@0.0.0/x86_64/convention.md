# crypto/sha256_maj x86-64 convention

- Parameters: `rdi` = `a`, `rsi` = `b`, `rdx` = `c`.
- Return: `rax` = `result`.
- Clobbers: rax, rcx, flags. Preserves: rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
