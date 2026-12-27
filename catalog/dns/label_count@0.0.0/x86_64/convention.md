# dns/label_count x86-64 convention

- ABI: `rdi = name` (readable, span `rsi`), `rsi = len` -> `rax = count`.
- Clobbers: rax, rcx, rdx, r8, flags. Preserves: rsi, rdi, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
