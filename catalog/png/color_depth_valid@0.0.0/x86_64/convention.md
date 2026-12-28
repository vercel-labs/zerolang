# png/color_depth_valid x86-64 convention

- ABI: `rdi = color_type` (`0..255`), `rsi = bit_depth` (`0..255`) -> `rax = valid` (`0 | 1`).
- Clobbers: rax, rcx, flags. Preserves: rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
