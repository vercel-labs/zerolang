# jpeg/is_standalone_marker x86-64 convention

- ABI: `rdi = m` (`0..255`) -> `rax = standalone` (`0 | 1`).
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
