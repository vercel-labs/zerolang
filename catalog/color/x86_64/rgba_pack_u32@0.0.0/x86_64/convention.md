# color/rgba_pack_u32 x86-64 convention

- ABI: `rdi = r`, `rsi = g`, `rdx = b`, `rcx = a` (`0..255`) -> `rax = argb` (`0xAARRGGBB`).
- Clobbers: rax, r8, flags. Preserves: rcx, rdx, rsi, rdi, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
