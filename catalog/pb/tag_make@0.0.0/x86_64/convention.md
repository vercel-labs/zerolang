# pb/tag_make x86-64 convention

- ABI: `rdi = field_num`, `rsi = wire_type` -> `rax = tag` (`u32`).
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
