# diff/classify_line x86-64 convention

- ABI: `rdi = line` (readable, span `rsi`), `rsi = len` -> `rax = kind` (`0..6`).
- Clobbers: rax, rdx, flags. Preserves: rcx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
