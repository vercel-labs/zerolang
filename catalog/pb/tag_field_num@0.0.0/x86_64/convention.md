# pb/tag_field_num x86-64 convention

- ABI: `rdi = tag` (`u32`) -> `rax = field_num` (`0..536870911`).
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
