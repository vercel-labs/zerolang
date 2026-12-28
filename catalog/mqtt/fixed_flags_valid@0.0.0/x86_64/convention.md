# mqtt/fixed_flags_valid x86-64 convention

- ABI: `rdi = b0` (`0..255`) -> `rax = valid` (`0 | 1`).
- Clobbers: rax, rdx, flags. Preserves: rcx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
