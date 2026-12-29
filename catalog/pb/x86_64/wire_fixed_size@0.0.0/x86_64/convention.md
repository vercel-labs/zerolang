# pb/wire_fixed_size x86-64 convention

- ABI: `rdi = wire_type` (`0..7`) -> `rax = bytes` (`0 | 4 | 8`).
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
