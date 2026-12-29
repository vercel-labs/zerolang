# sort/dedup_u64 x86-64 convention

- Parameters: `rdi` = `arr`, `rsi` = `count`.
- Return: `rax` = `new_count`.
- Clobbers: rax, rcx, rdx, r8, flags. Preserves: rsi, rdi, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
