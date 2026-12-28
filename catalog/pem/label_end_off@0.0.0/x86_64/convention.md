# pem/label_end_off x86-64 convention

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = off` (`-1` or `12..len-5`).
- Clobbers: rax, rcx, r8, flags. Preserves: rdx, rsi, rdi, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
