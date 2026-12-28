# color/rgb_pack_u32 x86-64 convention

- ABI: `rdi = r`, `rsi = g`, `rdx = b` (`0..255`) -> `rax = argb` (`0xFFRRGGBB`).
- Clobbers: rax, rcx, flags. Preserves: rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
