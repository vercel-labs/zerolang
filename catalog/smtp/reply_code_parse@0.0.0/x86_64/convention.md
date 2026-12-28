# smtp/reply_code_parse x86-64 convention

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = code` (`-1 | 200..559`).
- Clobbers: rax, rcx, rdx, flags. Preserves: rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
