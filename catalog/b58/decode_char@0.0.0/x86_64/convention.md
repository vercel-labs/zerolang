# b58/decode_char x86-64 convention

- ABI: `rdi = ch` (`0..255`) -> `rax = val` (`-1` or `0..57`).
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
