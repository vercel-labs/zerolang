# path/has_ctrl_or_nul x86-64 convention

- ABI: `rdi = path` (readable, span `rsi`), `rsi = len` -> `rax = has_ctrl` (`0 | 1`).
- Clobbers: rax, rcx, flags. Preserves: rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
