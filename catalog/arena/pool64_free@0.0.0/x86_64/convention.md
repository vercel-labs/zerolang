# arena/pool64_free x86-64 convention

- Parameters: `rdi` = `hdr`, `rsi` = `idx`.
- Return: `rax` = `status`.
- Clobbers: rax, rcx, rdx, r8, r9, r10, flags. Preserves: rsi, rdi, r11, rbx, rbp, rsp, r12, r13, r14, r15.
