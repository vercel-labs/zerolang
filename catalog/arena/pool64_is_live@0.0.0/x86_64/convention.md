# arena/pool64_is_live x86-64 convention

- Parameters: `rdi` = `hdr`, `rsi` = `idx`.
- Return: `rax` = `live_or_err`.
- Clobbers: rax, rcx, rdx, flags. Preserves: rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
