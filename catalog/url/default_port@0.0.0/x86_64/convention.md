# url/default_port x86-64 convention

- ABI: `rdi = scheme` (readable, span `rsi`), `rsi = len` -> `rax = port` (`0 | 21 | 80 | 443`).
- Clobbers: rax, rcx, flags. Preserves: rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
