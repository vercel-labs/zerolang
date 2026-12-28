# pb/tag_wire_type x86-64 convention

- ABI: `rdi = tag` (`u32`) -> `rax = wire_type` (`0..7`).
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
