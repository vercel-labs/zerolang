# color/rgb_luma_bt709 x86-64 convention

- ABI: `rdi = r`, `rsi = g`, `rdx = b` (`0..255`) -> `rax = luma` (`0..255`).
- Clobbers: rax, rcx, flags. Preserves: rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
