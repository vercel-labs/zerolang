# buf/u64_total x86-64 convention

- Parameters: `rdi` = `arr`, `rsi` = `len`.
- Return: `rax` = `total`.
- Clobbers: rax, rcx, flags. Preserves: rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
