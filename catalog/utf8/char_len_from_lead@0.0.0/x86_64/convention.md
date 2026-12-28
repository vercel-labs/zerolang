# utf8/char_len_from_lead x86-64 convention

- ABI: `rdi = lead` (`0..255`) -> `rax = byte_len` (`0..4`).
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
