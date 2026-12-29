# math/clamp_i64 x86-64 convention

- Parameters: `rdi` = `x`, `rsi` = `lo`, `rdx` = `hi`.
- Return: `rax` = `result`.
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
