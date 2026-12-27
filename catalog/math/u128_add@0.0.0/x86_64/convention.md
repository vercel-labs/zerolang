# math/u128_add x86-64 convention

- Parameters: `rdi` = `out`, `rsi` = `a`, `rdx` = `b`.
- Return: `rax` = `carry`.
- Clobbers: rax, rcx, r8, r9, r10, r11, flags. Preserves: rdx, rsi, rdi, rbx, rbp, rsp, r12, r13, r14, r15.
