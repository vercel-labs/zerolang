# sqlite/encoding_kind x86-64 convention

- ABI: `rdi = enc` (`u32`) -> `rax = kind` (`0..3`).
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
