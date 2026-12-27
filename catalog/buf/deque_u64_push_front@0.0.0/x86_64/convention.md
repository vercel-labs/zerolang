# buf/deque_u64_push_front x86-64 convention

- Parameters: `rdi` = `hdr`, `rsi` = `data`, `rdx` = `cap`, `rcx` = `value`.
- Return: `rax` = `status`.
- Clobbers: rax, r8, r9, flags. Preserves: rcx, rdx, rsi, rdi, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
