# arena/pool64_alloc x86-64 convention

- Parameters: `rdi` = `hdr`.
- Return: `rax` = `slot_or_err`.
- Clobbers: rax, rcx, rdx, r8, r9, flags. Preserves: rsi, rdi, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
