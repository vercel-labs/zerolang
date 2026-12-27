# math/u128_sub x86-64 convention

- Parameters: `rdi` = `out`, `rsi` = `a`, `rdx` = `b`.
- Return: `rax` = `borrow`.
- Clobbers: rax, rcx, r8, r9, r10, r11, flags. Preserves: rdx, rsi, rdi, rbx, rbp, rsp, r12, r13, r14, r15.
