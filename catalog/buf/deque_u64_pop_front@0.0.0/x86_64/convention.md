# buf/deque_u64_pop_front x86-64 convention

- Parameters: `rdi` = `hdr`, `rsi` = `data`, `rdx` = `cap`, `rcx` = `out_val`.
- Return: `rax` = `status`.
- Clobbers: rax, r8, r9, r10, flags. Preserves: rcx, rdx, rsi, rdi, r11, rbx, rbp, rsp, r12, r13, r14, r15.
