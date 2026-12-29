# path/is_unc_root x86-64 convention

- ABI: `rdi = path` (readable, span `rsi`), `rsi = len` -> `rax = is_unc` (`0 | 1`).
- Clobbers: rax, rcx, rdx, flags. Preserves: rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
