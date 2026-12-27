# path/has_single_dot x86-64 convention

- ABI: `rdi = path` (readable, span `rsi`), `rsi = len` -> `rax = has_dot` (`0 | 1`).
- Clobbers: rax, rcx, rdx, r8, flags. Preserves: rsi, rdi, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
