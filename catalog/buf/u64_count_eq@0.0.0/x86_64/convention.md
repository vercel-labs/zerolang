# buf/u64_count_eq x86-64 convention

- Parameters: `rdi` = `arr`, `rsi` = `len`, `rdx` = `target`.
- Return: `rax` = `count`.
- Clobbers: rax, rcx, r8, flags. Preserves: rdx, rsi, rdi, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
