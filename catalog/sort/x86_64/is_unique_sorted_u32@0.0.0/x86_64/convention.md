# sort/is_unique_sorted_u32 x86-64 convention

- Parameters: `rdi` = `ptr`, `rsi` = `count`.
- Return: `rax` = `unique_sorted`.
- Clobbers: rax, rcx, rdx, r8, flags. Preserves: rsi, rdi, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
