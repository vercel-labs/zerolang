# http/method_is_safe x86-64 convention

- ABI: `rdi = method` (readable, span `rsi`), `rsi = len` -> `rax = is_safe` (`0 | 1`).
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
