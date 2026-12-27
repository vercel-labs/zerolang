# str/ascii_lcp_len x86-64 convention

- Parameters: `rdi` = `a`, `rsi` = `b`, `rdx` = `len`.
- Return: `rax` = `lcp` (`0..len`).
- Clobbers: rax, r8, r9, flags. Preserves: rcx, rdx, rsi, rdi, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
