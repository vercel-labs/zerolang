# email/smtp_reply_code x86-64 convention

- ABI: `rdi = line` (readable, span `rsi`), `rsi = len` -> `rax = code` (`-1` or `200..599`).
- Clobbers: rax, rcx, rdx, flags. Preserves: rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
