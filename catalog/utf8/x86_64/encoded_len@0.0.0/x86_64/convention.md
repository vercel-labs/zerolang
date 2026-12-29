# utf8/encoded_len x86-64 convention

- ABI: `rdi = cp` (`0..0xffffffff`) -> `rax = byte_len` (`0..4`).
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
