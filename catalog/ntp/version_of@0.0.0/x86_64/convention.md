# ntp/version_of x86-64 convention

- ABI: `rdi = b0` (`0..255`) -> `rax = vn` (`0..7`).
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
