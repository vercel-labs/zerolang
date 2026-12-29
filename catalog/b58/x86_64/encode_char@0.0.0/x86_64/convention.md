# b58/encode_char x86-64 convention

- ABI: `rdi = val` (`0..57`) -> `rax = ch` (`0x31..0x7a`).
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
