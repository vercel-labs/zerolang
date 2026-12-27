# buf/deque_u64_init x86-64 convention

- Parameters: `rdi` = `hdr`, `rsi` = `cap`.
- Return: `rax` = `status`.
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
