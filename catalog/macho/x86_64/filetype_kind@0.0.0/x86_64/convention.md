# macho/filetype_kind x86-64 convention

- ABI: `rdi = ft` (`u32`) -> `rax = kind` (`0..12`).
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
