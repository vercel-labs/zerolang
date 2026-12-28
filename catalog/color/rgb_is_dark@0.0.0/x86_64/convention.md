# color/rgb_is_dark x86-64 convention

- ABI: `rdi = r`, `rsi = g`, `rdx = b` (`0..255`) -> `rax = is_dark` (`0 | 1`).
- Clobbers: rax, rcx, flags. Preserves: rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
