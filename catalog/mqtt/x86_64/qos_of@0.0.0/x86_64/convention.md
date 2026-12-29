# mqtt/qos_of x86-64 convention

- ABI: `rdi = b0` (`0..255`) -> `rax = qos` (`-1 | 0 | 1 | 2`).
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
