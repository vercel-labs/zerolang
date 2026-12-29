# mqtt/rem_len_bytes x86-64 convention

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = nbytes` (`0..4`).
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
